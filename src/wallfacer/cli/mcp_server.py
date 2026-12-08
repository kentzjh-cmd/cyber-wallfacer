"""Zero-dependency stdio JSON-RPC 2.0 MCP server for Cyber Wallfacer (S4-3).

Exposes safe, evidence-enforced blue-team security tools to external Coding
Agents without introducing any third-party MCP SDK dependency. Every mutating
verdict or closure operation strictly enforces ``enforce_verdict_evidence`` and
sandbox proof-of-closure (no evidence-less ``CLOSED`` transitions allowed).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from wallfacer.agentcore import RegexRedactor, enforce_verdict_evidence
from wallfacer.closure import (
    MinimalCostClosurePlanner,
    build_remediation_brief,
    render_pr_closure_markdown,
    select_remediation_option,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ChainStatus,
    GateVerdict,
    ProofOfClosureResult,
)
from wallfacer.sandbox import TwinSandbox, build_workspace_sandbox
from wallfacer.service import WorkspacePipelineService, analyze_workspace_gaps
from wallfacer.workspace import (
    LocalWorkspaceManager,
    discover_workspace,
    validate_workspace_manifest,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "cyber-wallfacer"
SERVER_VERSION = "0.5.0"

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "wallfacer_workspace_status",
        "description": (
            "Load a Cyber Wallfacer workspace, validate wallfacer.yaml schema & secret hygiene, "
            "and return source statuses and graph statistics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_discover_workspace",
        "description": (
            "Preview auto-discovered code, SAST, WAF, baseline, EDR, and cloud sources in a "
            "directory (read-only dry-run; does not write to disk)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "Target directory to inspect"},
                "project_id": {"type": "string"},
                "name": {"type": "string"},
            },
            "required": ["directory"],
        },
    },
    {
        "name": "wallfacer_list_gaps",
        "description": (
            "Analyze a workspace and return the versioned blue-team gap inventory "
            "(missing layers, source errors, unverified/unclosed chains, auth gaps)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "sync": {"type": "boolean", "description": "Sync sources and deduce chains before analyzing gaps"},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_run_pipeline",
        "description": (
            "Run read-only sync, alignment, Kill Chain reverse deduction, and optional isolated "
            "sandbox verification on a workspace."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "verify": {"type": "boolean", "description": "Run isolated sandbox verification"},
                "sandbox": {
                    "type": "string",
                    "enum": ["local_rule", "twin", "live"],
                    "description": "Optional sandbox backend override",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_verify_gate",
        "description": (
            "Replay isolated sandbox verification for a specific chain and gate, enforcing "
            "evidence-backed verdicts via enforce_verdict_evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "chain_id": {"type": "string"},
                "gate_id": {"type": "string"},
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
    {
        "name": "wallfacer_get_remediation_brief",
        "description": (
            "Return a redacted, Coding-Agent-ready remediation brief (wallfacer.remediation_brief.v1) "
            "for a specific attack chain, including entry route, sink coordinates, failed gates, "
            "ranked remediations, and regression contract."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "chain_id": {"type": "string", "description": "Target attack chain ID"},
                "preferred_action": {
                    "type": "string",
                    "description": "Preferred remediation action_type (default: code_patch)",
                },
                "verify": {
                    "type": "boolean",
                    "description": "Run isolated sandbox gate verification before compiling the brief",
                },
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
    {
        "name": "wallfacer_close_chain",
        "description": (
            "Plan minimal-cost remediation and verify proof-of-closure inside an isolated sandbox. "
            "Refuses to mark any chain CLOSED without deterministic sandbox proof, benign control "
            "pass (when declared), and verifiable evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "chain_id": {"type": "string"},
                "action_type": {
                    "type": "string",
                    "description": "Optional remediation action_type to verify (e.g. code_patch, waf_virtual_patch)",
                },
                "apply_sandbox": {
                    "type": "boolean",
                    "description": "Must be true to run sandbox proof-of-closure; false returns ranked plan only",
                },
                "force_closed": {
                    "type": "boolean",
                    "description": "Rejected by safety guardrail: evidence-less CLOSED transitions are forbidden",
                },
                "require_control_check": {
                    "type": "boolean",
                    "description": "Reject closure when a declared benign control probe fails (default: true)",
                },
                "include_pr_evidence": {
                    "type": "boolean",
                    "description": "Include PR-ready closure_proof_markdown block in output (default: true)",
                },
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
)


class WallfacerMcpServer:
    """Pure-stdlib JSON-RPC 2.0 MCP server for blue-team workflows."""

    def __init__(
        self,
        *,
        manager: LocalWorkspaceManager | None = None,
        allowed_roots: tuple[Path, ...] | None = None,
    ) -> None:
        self._manager = manager or LocalWorkspaceManager()
        self._allowed_roots = (
            tuple(p.resolve() for p in allowed_roots) if allowed_roots is not None else None
        )
        self._redactor = RegexRedactor()

    def _resolve_workspace_path(self, raw_path: str) -> Path:
        candidate = Path(str(raw_path or "").strip()).resolve()
        if self._allowed_roots is not None:
            if not any(
                candidate == root or root in candidate.parents for root in self._allowed_roots
            ):
                raise PermissionError(
                    f"Workspace path '{candidate}' is outside allowed MCP roots."
                )
        return candidate

    def _serialize_chain_summary(self, chain: Any) -> dict[str, Any]:
        return {
            "chain_id": chain.chain_id,
            "status": chain.status.value,
            "impact_level": chain.impact_level.value,
            "verification_level": chain.verification_level.value,
            "gates": [
                {
                    "gate_id": g.gate_id,
                    "stage": g.stage.value,
                    "layer": g.layer.value,
                    "verdict": g.verdict.value,
                    "verification_level": g.verification_level.value,
                    "evidence_count": len(g.evidences),
                }
                for g in chain.gates
            ],
        }

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Dispatch an MCP tool invocation and return a structured JSON-safe dict."""
        if name == "wallfacer_workspace_status":
            ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
            validation = validate_workspace_manifest(ws_dir)
            ws = self._manager.load_workspace(str(ws_dir))
            statuses = self._manager.check_sources(ws, persist=False)
            return {
                "project_id": ws.project_id,
                "name": ws.name,
                "root_dir": ws.root_dir,
                "manifest_validation": validation.to_dict(),
                "sources": [
                    {
                        "source_id": s.source_id,
                        "layer": s.layer.value,
                        "provider": s.provider,
                        "mode": s.mode.value,
                        "status": statuses.get(s.source_id, s.status).value,
                        "location": s.location,
                    }
                    for s in ws.sources
                ],
            }

        if name == "wallfacer_discover_workspace":
            target_dir = self._resolve_workspace_path(str(arguments.get("directory") or ""))
            ws = discover_workspace(
                target_dir,
                project_id=str(arguments.get("project_id") or ""),
                name=str(arguments.get("name") or ""),
            )
            return {
                "dry_run": True,
                "project_id": ws.project_id,
                "name": ws.name,
                "sandbox": ws.verification.sandbox,
                "sources": [
                    {
                        "source_id": s.source_id,
                        "layer": s.layer.value,
                        "provider": s.provider,
                        "location": s.location,
                        "mode": s.mode.value,
                    }
                    for s in ws.sources
                ],
            }

        if name == "wallfacer_list_gaps":
            ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
            ws = self._manager.load_workspace(str(ws_dir))
            store = SecurityGraph()
            chains = None
            if bool(arguments.get("sync", True)):
                service = WorkspacePipelineService(self._manager)
                service.sync_and_align(ws, store)
                chains = service.deduce(ws, store)
            return analyze_workspace_gaps(self._manager, store, ws, chains=chains)

        if name == "wallfacer_run_pipeline":
            ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
            ws = self._manager.load_workspace(str(ws_dir))
            store = SecurityGraph()
            service = WorkspacePipelineService(self._manager)
            service.sync_and_align(ws, store)
            chains = service.deduce(ws, store)
            sandbox_kind = arguments.get("sandbox")
            if bool(arguments.get("verify", False)):
                sandbox = build_workspace_sandbox(
                    store,
                    ws,
                    sandbox_kind=str(sandbox_kind) if sandbox_kind else None,
                )
                try:
                    for chain in chains:
                        for gate in chain.gates:
                            if gate.verdict == GateVerdict.UNKNOWN and gate.stage in getattr(
                                sandbox, "supported_stages", ()
                            ):
                                sandbox.verify_gate(chain, gate)
                                if gate.verdict != GateVerdict.UNKNOWN:
                                    enforce_verdict_evidence(gate)
                finally:
                    if isinstance(sandbox, TwinSandbox):
                        sandbox.close()
            return {
                "project_id": ws.project_id,
                "chain_count": len(chains),
                "chains": [self._serialize_chain_summary(c) for c in chains],
            }

        if name == "wallfacer_verify_gate":
            ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
            chain_id = str(arguments.get("chain_id") or "").strip()
            gate_id = str(arguments.get("gate_id") or "").strip()
            ws = self._manager.load_workspace(str(ws_dir))
            store = SecurityGraph()
            service = WorkspacePipelineService(self._manager)
            service.sync_and_align(ws, store)
            chains = service.deduce(ws, store)
            target_chain = next((c for c in chains if c.chain_id == chain_id), None)
            if target_chain is None:
                raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
            sandbox_kind = arguments.get("sandbox")
            sandbox = build_workspace_sandbox(
                store,
                ws,
                sandbox_kind=str(sandbox_kind) if sandbox_kind else None,
            )
            try:
                verified_gates: list[dict[str, Any]] = []
                for gate in target_chain.gates:
                    if gate_id and gate.gate_id != gate_id:
                        continue
                    sandbox.verify_gate(target_chain, gate)
                    if gate.verdict != GateVerdict.UNKNOWN:
                        enforce_verdict_evidence(gate)
                    verified_gates.append(
                        {
                            "gate_id": gate.gate_id,
                            "verdict": gate.verdict.value,
                            "verification_level": gate.verification_level.value,
                            "evidence_count": len(gate.evidences),
                        }
                    )
            finally:
                if isinstance(sandbox, TwinSandbox):
                    sandbox.close()
            return {
                "chain": self._serialize_chain_summary(target_chain),
                "verified_gates": verified_gates,
            }

        if name == "wallfacer_get_remediation_brief":
            ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
            chain_id = str(arguments.get("chain_id") or "").strip()
            preferred_action = str(arguments.get("preferred_action") or "code_patch").strip()
            ws = self._manager.load_workspace(str(ws_dir))
            store = SecurityGraph()
            service = WorkspacePipelineService(self._manager)
            service.sync_and_align(ws, store)
            chains = service.deduce(ws, store)
            target_chain = next((c for c in chains if c.chain_id == chain_id), None)
            if target_chain is None:
                raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
            sandbox_kind = str(arguments.get("sandbox") or ws.verification.sandbox or "local_rule")
            if bool(arguments.get("verify", False)):
                sandbox = build_workspace_sandbox(
                    store,
                    ws,
                    sandbox_kind=str(arguments.get("sandbox")) if arguments.get("sandbox") else None,
                )
                try:
                    for gate in target_chain.gates:
                        if gate.verdict == GateVerdict.UNKNOWN and gate.stage in getattr(
                            sandbox, "supported_stages", ()
                        ):
                            sandbox.verify_gate(target_chain, gate)
                            if gate.verdict != GateVerdict.UNKNOWN:
                                enforce_verdict_evidence(gate)
                finally:
                    if isinstance(sandbox, TwinSandbox):
                        sandbox.close()
            planner = MinimalCostClosurePlanner()
            options = planner.plan_remediations(target_chain, store=store)
            return build_remediation_brief(
                target_chain,
                store,
                options=options,
                preferred_action=preferred_action,
                sandbox_kind=sandbox_kind,
                redactor=self._redactor,
            )

        if name == "wallfacer_close_chain":
            # Guardrail: explicitly reject any attempt to force CLOSED without sandbox proof.
            if bool(arguments.get("force_closed", False)):
                raise ValueError(
                    "Evidence guardrail violation: cannot force a chain to CLOSED without "
                    "deterministic sandbox proof-of-closure and verifiable evidence."
                )
            ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
            chain_id = str(arguments.get("chain_id") or "").strip()
            apply_sandbox = bool(arguments.get("apply_sandbox", False))
            action_type = str(arguments.get("action_type") or "").strip() or None
            require_control_check = bool(arguments.get("require_control_check", True))
            include_pr_evidence = bool(arguments.get("include_pr_evidence", True))
            ws = self._manager.load_workspace(str(ws_dir))
            store = SecurityGraph()
            service = WorkspacePipelineService(self._manager)
            service.sync_and_align(ws, store)
            chains = service.deduce(ws, store)
            target_chain = next((c for c in chains if c.chain_id == chain_id), None)
            if target_chain is None:
                raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
            planner = MinimalCostClosurePlanner()
            options = planner.plan_remediations(target_chain, store=store)
            if not apply_sandbox:
                return {
                    "chain": self._serialize_chain_summary(target_chain),
                    "closed": False,
                    "remediation_options": [
                        {
                            "layer": opt.layer.value,
                            "title": opt.title,
                            "action_type": opt.action_type,
                            "estimated_cost": opt.estimated_cost,
                        }
                        for opt in options
                    ],
                }
            selected = select_remediation_option(options, action_type=action_type)
            sandbox_kind = arguments.get("sandbox")
            sandbox = build_workspace_sandbox(
                store,
                ws,
                sandbox_kind=str(sandbox_kind) if sandbox_kind else None,
            )
            try:
                proof: ProofOfClosureResult = sandbox.verify_closure(target_chain, selected)
                if require_control_check and proof.control_passed is False:
                    raise ValueError(
                        f"Benign control regression check failed for chain '{chain_id}'; "
                        "refusing to mark chain CLOSED because the remediation broke legitimate traffic."
                    )
                if not proof.closed or not proof.evidences:
                    raise ValueError(
                        f"Sandbox proof-of-closure failed for chain '{chain_id}'; "
                        "refusing to mark chain CLOSED without verified closure evidence."
                    )
                target_chain.mark_closed(list(proof.evidences))
            finally:
                if isinstance(sandbox, TwinSandbox):
                    sandbox.close()
            result: dict[str, Any] = {
                "chain": self._serialize_chain_summary(target_chain),
                "closed": target_chain.status == ChainStatus.CLOSED,
                "remediation": selected.title,
                "action_type": selected.action_type,
                "control_passed": proof.control_passed,
                "evidence_count": len(proof.evidences),
            }
            if include_pr_evidence:
                result["closure_proof_markdown"] = render_pr_closure_markdown(
                    target_chain, proof, redactor=self._redactor
                )
            return result

        raise KeyError(f"Unknown MCP tool: {name!r}")

    def handle_message(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        req_id = request.get("id")
        method = str(request.get("method") or "")
        params = request.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        # Notifications have no 'id' and require no response.
        if req_id is None and method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    },
                }
            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}
            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": list(TOOL_DEFINITIONS)},
                }
            if method == "tools/call":
                tool_name = str(params.get("name") or "")
                tool_args = params.get("arguments") or {}
                if not isinstance(tool_args, dict):
                    raise ValueError("tools/call arguments must be a JSON object")
                payload = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except (PermissionError, ValueError, KeyError, FileNotFoundError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }
        except Exception as exc:  # pragma: no cover - defensive boundary
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": self._redactor.redact_text(str(exc))},
            }

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        """Run the newline-delimited JSON-RPC 2.0 loop over stdio."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            if not isinstance(msg, dict):
                continue
            response = self.handle_message(msg)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
                out_stream.flush()
        return 0


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "TOOL_DEFINITIONS",
    "WallfacerMcpServer",
]
