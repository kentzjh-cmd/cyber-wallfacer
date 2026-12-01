"""Controlled Wallbreaker agent tools with workspace confinement, redaction, and evidence gates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentGuardrailError,
    AgentTool,
    Redactor,
    RegexRedactor,
    enforce_verdict_evidence,
)
from wallfacer.graph import GraphStore
from wallfacer.models import (
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    VerificationLevel,
)
from wallfacer.sandbox import VerificationSandbox


class QueryGraphTool:
    """List security graph nodes filtered by optional node_type, layer, or service."""

    name = "query_graph"
    description = "Query nodes in the project security graph by optional node_type, layer, or service."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "node_type": {"type": "string"},
            "layer": {"type": "string"},
            "service": {"type": "string"},
        },
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        node_type = args.get("node_type")
        layer = args.get("layer")
        service = args.get("service")
        matched: list[dict[str, Any]] = []
        for node in self._store.list_nodes(project_id=self._project_id):
            if node_type and node.node_type.value != node_type:
                continue
            if layer and node.layer.value != layer:
                continue
            if service and str(node.attributes.get("service", "")) != service:
                continue
            matched.append(
                {
                    "node_id": node.node_id,
                    "node_type": node.node_type.value,
                    "layer": node.layer.value,
                    "name": node.name,
                    "attributes": self._redactor.redact_mapping(node.attributes),
                }
            )
        return {"count": len(matched), "nodes": matched}


class GetBackwardPathsTool:
    """Trace cycle-free entry paths ending at a target node."""

    name = "get_backward_paths"
    description = "Find entry-to-target backward paths in the security graph."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "target_id": {"type": "string"},
            "max_depth": {"type": "integer", "default": 8},
            "min_confidence": {"type": "number", "default": 0.75},
        },
        "required": ["target_id"],
    }

    def __init__(self, store: GraphStore, project_id: str) -> None:
        self._store = store
        self._project_id = project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        target_id = str(args["target_id"])
        max_depth = int(args.get("max_depth", 8))
        min_conf = float(args.get("min_confidence", 0.75))
        paths = self._store.find_backward_paths(
            target_id=target_id,
            project_id=self._project_id,
            max_depth=max_depth,
            min_confidence=min_conf,
        )
        return {"target_id": target_id, "paths": paths}


class GetBlastRadiusTool:
    """Compute forward downstream reachability from a code anchor or workload."""

    name = "get_blast_radius"
    description = "Compute downstream blast radius including IAM roles, EDR coverage, and crown jewels."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "anchor_id": {"type": "string"},
            "max_depth": {"type": "integer", "default": 8},
            "min_confidence": {"type": "number", "default": 0.75},
        },
        "required": ["anchor_id"],
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        anchor_id = str(args["anchor_id"])
        max_depth = int(args.get("max_depth", 8))
        min_conf = float(args.get("min_confidence", 0.75))
        nodes = self._store.find_blast_radius(
            anchor_id=anchor_id,
            project_id=self._project_id,
            max_depth=max_depth,
            min_confidence=min_conf,
        )
        return {
            "anchor_id": anchor_id,
            "reachable": [
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type.value,
                    "layer": n.layer.value,
                    "attributes": self._redactor.redact_mapping(n.attributes),
                }
                for n in nodes
            ],
        }


class ReadCodeContextTool:
    """Read redacted source code lines strictly confined within the workspace root."""

    name = "read_code_context"
    description = "Read redacted source snippet within the project workspace directory."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "start_line": {"type": "integer", "default": 1},
            "end_line": {"type": "integer", "default": 50},
        },
        "required": ["path"],
    }

    def __init__(self, workspace_root: str | Path, redactor: Redactor) -> None:
        self._root = Path(workspace_root).resolve()
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        rel_path = Path(str(args["path"]))
        candidate = rel_path.resolve() if rel_path.is_absolute() else (self._root / rel_path).resolve()
        if not candidate.is_relative_to(self._root):
            raise AgentGuardrailError(
                f"Path escape blocked: {args['path']!r} is outside workspace root {self._root}."
            )
        if not candidate.is_file():
            raise AgentGuardrailError(f"Source file not found inside workspace: {args['path']!r}")

        lines = candidate.read_text(encoding="utf-8").splitlines()
        start = max(1, int(args.get("start_line", 1)))
        end = min(len(lines), int(args.get("end_line", start + 49)))
        snippet = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1))
        redacted_snippet = self._redactor.redact_text(snippet)
        rel_display = str(candidate.relative_to(self._root)).replace("\\", "/")
        return {
            "path": rel_display,
            "start_line": start,
            "end_line": end,
            "content": redacted_snippet,
            "evidences": [
                {
                    "source": "workspace-code",
                    "location": f"{rel_display}:{start}-{end}",
                    "summary": f"Inspected source lines {start}-{end}",
                }
            ],
        }


class InspectWafRulesTool:
    """Inspect WAF policy mode and child SecRule expressions in the security graph."""

    name = "inspect_waf_rules"
    description = "Inspect WAF policies and attached WAF rules in the security graph."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"policy_id": {"type": "string"}},
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        policy_filter = args.get("policy_id")
        policies: list[dict[str, Any]] = []
        for node in self._store.list_nodes(project_id=self._project_id):
            if node.node_type != NodeType.WAF_POLICY:
                continue
            if policy_filter and node.node_id != policy_filter:
                continue
            rules: list[dict[str, Any]] = []
            for edge in self._store.outgoing(node.node_id, project_id=self._project_id):
                rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
                if rel != RelationType.HAS_RULE.value:
                    continue
                rule_node = self._store.get_node(edge.target_id, project_id=self._project_id)
                if rule_node is not None:
                    rules.append(
                        {
                            "node_id": rule_node.node_id,
                            "name": rule_node.name,
                            "attributes": self._redactor.redact_mapping(rule_node.attributes),
                        }
                    )
            policies.append(
                {
                    "policy_id": node.node_id,
                    "mode": node.attributes.get("mode", "unknown"),
                    "attributes": self._redactor.redact_mapping(node.attributes),
                    "rules": rules,
                }
            )
        return {"policies": policies}


class ReplayInSandboxTool:
    """Replay an attack chain inside the isolated verification sandbox."""

    name = "replay_in_sandbox"
    description = "Execute deterministic exploit replay inside the isolated sandbox."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"chain_id": {"type": "string"}},
        "required": ["chain_id"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        sandbox: VerificationSandbox | None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._sandbox = sandbox

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._sandbox is None:
            raise AgentGuardrailError("No VerificationSandbox configured for replay_in_sandbox.")
        chain_id = str(args["chain_id"])
        chain = self._store.get_chain(chain_id, project_id=self._project_id)
        if chain is None:
            raise AgentGuardrailError(f"AttackChain '{chain_id}' not found in project '{self._project_id}'.")
        result = self._sandbox.replay_chain(chain)
        return {
            "chain_id": result.chain_id,
            "gate_id": result.gate_id,
            "waf_blocked": result.waf_blocked,
            "sink_triggered": result.sink_triggered,
            "http_status": result.http_status,
            "matched_rule_ids": list(result.matched_rule_ids),
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
                for ev in result.evidences
            ],
        }


class RecordGateVerdictTool:
    """Record or update an evidence-backed ControlGate verdict on a persisted AttackChain."""

    name = "record_gate_verdict"
    description = "Record a ControlGate verdict on an AttackChain after passing evidence guardrails."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "layer": {"type": "string"},
            "stage": {"type": "string"},
            "verdict": {"type": "string"},
            "verification_level": {"type": "string"},
            "description": {"type": "string"},
            "evidences": {"type": "array"},
        },
        "required": ["chain_id", "gate_id", "layer", "stage", "verdict", "description", "evidences"],
    }

    def __init__(self, store: GraphStore, project_id: str) -> None:
        self._store = store
        self._project_id = project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"])
        chain = self._store.get_chain(chain_id, project_id=self._project_id)
        if chain is None:
            raise AgentGuardrailError(f"AttackChain '{chain_id}' not found in project '{self._project_id}'.")

        evidences = [
            Evidence(
                source=str(ev["source"]),
                location=str(ev["location"]),
                summary=str(ev["summary"]),
                raw_ref=ev.get("raw_ref"),
            )
            for ev in args.get("evidences", [])
        ]
        gate = ControlGate(
            gate_id=str(args["gate_id"]),
            layer=ControlLayer(args["layer"]),
            stage=KillChainStage(args["stage"]),
            description=str(args["description"]),
            verdict=GateVerdict(args["verdict"]),
            verification_level=VerificationLevel(
                args.get("verification_level", VerificationLevel.STATIC_ANALYSIS.value)
            ),
            evidences=evidences,
            node_id=args.get("node_id"),
        )
        enforce_verdict_evidence(gate)

        replaced = False
        for idx, existing in enumerate(chain.gates):
            if existing.gate_id == gate.gate_id:
                chain.gates[idx] = gate
                replaced = True
                break
        if not replaced:
            chain.gates.append(gate)

        status = chain.refresh_status()
        self._store.save_chain(chain)
        return {
            "chain_id": chain.chain_id,
            "gate_id": gate.gate_id,
            "verdict": gate.verdict.value,
            "chain_status": status.value,
            "evidence_count": len(gate.evidences),
        }


def build_wallbreaker_tools(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    sandbox: VerificationSandbox | None = None,
    redactor: Redactor | None = None,
) -> list[AgentTool]:
    """Build the standard 7 controlled Wallbreaker tools for a workspace."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    return [
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        GetBlastRadiusTool(store, project_id, active_redactor),
        ReadCodeContextTool(workspace_root, active_redactor),
        InspectWafRulesTool(store, project_id, active_redactor),
        ReplayInSandboxTool(store, project_id, sandbox),
        RecordGateVerdictTool(store, project_id),
    ]


__all__ = [
    "GetBackwardPathsTool",
    "GetBlastRadiusTool",
    "InspectWafRulesTool",
    "QueryGraphTool",
    "ReadCodeContextTool",
    "RecordGateVerdictTool",
    "ReplayInSandboxTool",
    "build_wallbreaker_tools",
]
