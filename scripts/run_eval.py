"""Lightweight quantitative evaluation runner for Cyber Wallfacer."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import threading
import time
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from wallfacer.agentcore import LLMClient
from wallfacer.agentcore.llm import OpenAICompatibleClient
from wallfacer.deduction import WallbreakerAgentEngine, WallbreakerDeductionEngine
from wallfacer.deduction.collab_telemetry import (
    build_gate_from_observation,
    compute_collaboration_telemetry,
    verification_level_for_observation,
)
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.guardrails.framing import frame_untrusted_output, verify_framed_output
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ControlLayer,
    DeploymentBinding,
    ExecutionObservation,
    GateVerdict,
    NodeType,
    ObservationOutcome,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
)
from wallfacer.playbooks import PLAYBOOK_ENV_VAR
from wallfacer.sandbox import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    LocalRuleSandbox,
)
from wallfacer.sandbox.probe_dispatcher import AsyncProbeDispatcher


@dataclass
class _StubRouteBehavior:
    waf_status: int
    waf_body: str
    waf_headers: dict[str, str]
    direct_status: int
    direct_body: str
    direct_headers: dict[str, str]


class _LocalEvalStubServer:
    """In-process loopback HTTP stub hosting /waf/* and /direct/* endpoints for live_http cases."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._behavior = _StubRouteBehavior(200, "{}", {}, 200, "{}", {})
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self._serve()

            def do_POST(self) -> None:
                self._serve()

            def _serve(self) -> None:
                try:
                    content_len = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    content_len = 0
                if content_len > 0:
                    self.rfile.read(min(content_len, 1_048_576))
                path = urlsplit(self.path).path
                with outer._lock:
                    beh = outer._behavior
                if path.startswith("/waf"):
                    status, body, headers = beh.waf_status, beh.waf_body, beh.waf_headers
                elif path.startswith("/direct"):
                    status, body, headers = beh.direct_status, beh.direct_body, beh.direct_headers
                else:
                    status, body, headers = 404, "not found", {}
                encoded = body.encode("utf-8")
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def waf_base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}/waf"

    @property
    def direct_base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}/direct"

    def set_behavior(self, spec: dict[str, Any]) -> None:
        waf = dict(spec.get("waf_behavior") or {})
        direct = dict(spec.get("direct_behavior") or {})
        with self._lock:
            self._behavior = _StubRouteBehavior(
                waf_status=int(waf.get("status", 200)),
                waf_body=str(waf.get("body", "")),
                waf_headers={str(k): str(v) for k, v in (waf.get("headers") or {}).items()},
                direct_status=int(direct.get("status", 200)),
                direct_body=str(direct.get("body", "")),
                direct_headers={str(k): str(v) for k, v in (direct.get("headers") or {}).items()},
            )

    def __enter__(self) -> _LocalEvalStubServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(pct * len(ordered)) - 1))
    return round(ordered[idx], 2)


def _parse_bindings(raw_bindings: list[dict[str, Any]]) -> list[DeploymentBinding]:
    bindings: list[DeploymentBinding] = []
    for item in raw_bindings:
        bindings.append(
            DeploymentBinding(
                binding_id=str(item["binding_id"]),
                service=str(item.get("service", "")),
                repo_path=str(item.get("repo_path", "")),
                image=str(item.get("image", "")),
                cluster=str(item.get("cluster", "")),
                namespace=str(item.get("namespace", "")),
                container_ids=tuple(str(x) for x in item.get("container_ids", ())),
                network_scope=str(item.get("network_scope", "")),
            )
        )
    return bindings


def _build_live_sandbox(
    store: SecurityGraph,
    project_id: str,
    stub_server: _LocalEvalStubServer,
    live_spec: dict[str, Any],
) -> LiveHttpSandbox:
    stub_server.set_behavior(live_spec)
    probe_raw = dict(live_spec.get("probe") or {})
    probe = LiveProbe(
        probe_id=str(probe_raw.get("probe_id", "eval-probe")),
        vuln_type=str(probe_raw.get("vuln_type", "SQLi")),
        entry_point=str(probe_raw.get("entry_point", "/")),
        method=str(probe_raw.get("method", "GET")),
        params={str(k): str(v) for k, v in (probe_raw.get("params") or {}).items()},
        headers={str(k): str(v) for k, v in (probe_raw.get("headers") or {}).items()},
        body=probe_raw.get("body"),
        blocked_status=tuple(int(x) for x in probe_raw.get("blocked_status", (403, 406, 302))),
        block_markers=tuple(str(x) for x in probe_raw.get("block_markers", ())),
        event_id_pattern=str(probe_raw.get("event_id_pattern") or r"event_id:\s*([a-f0-9]{8,})"),
        sink=dict(probe_raw.get("sink") or {}),
        wildcard=bool(probe_raw.get("wildcard", False)),
    )
    profile = LiveProbeProfile(
        profile_id=f"eval-{project_id}",
        waf_base_url=stub_server.waf_base_url,
        direct_base_url=stub_server.direct_base_url,
        timeout=5,
        probes=(probe,),
    )
    return LiveHttpSandbox(store, project_id=project_id, profile=profile)


def _evaluate_case(
    case: dict[str, Any],
    stub_server: _LocalEvalStubServer,
    *,
    llm_client: LLMClient | None = None,
) -> dict[str, Any]:
    case_id = str(case["case_id"])
    category = str(case["category"])
    project_id = f"eval-{case_id}"
    store = SecurityGraph()

    for node_raw in case.get("nodes", []):
        store.upsert_node(
            SecurityNode(
                node_id=str(node_raw["node_id"]),
                node_type=NodeType(str(node_raw["node_type"])),
                layer=ControlLayer(str(node_raw["layer"])),
                name=str(node_raw["name"]),
                attributes=dict(node_raw.get("attributes") or {}),
                project_id=project_id,
            )
        )
    for edge_raw in case.get("edges", []):
        rel_str = str(edge_raw["relation"])
        try:
            rel: RelationType | str = RelationType(rel_str)
        except ValueError:
            rel = rel_str
        store.upsert_edge(
            SecurityEdge(
                source_id=str(edge_raw["source_id"]),
                target_id=str(edge_raw["target_id"]),
                relation=rel,
                confidence=float(edge_raw.get("confidence", 1.0)),
                project_id=project_id,
            )
        )

    started_at = time.perf_counter()
    bindings = _parse_bindings(list(case.get("bindings") or []))
    DeterministicEntityAligner().align(store, project_id=project_id, bindings=bindings)
    chains = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=project_id)

    sandbox_mode = str(case.get("sandbox_mode") or "local_rule")
    sandbox: LocalRuleSandbox | LiveHttpSandbox
    if sandbox_mode == "live_http":
        sandbox = _build_live_sandbox(
            store, project_id, stub_server, dict(case.get("live_http_spec") or {})
        )
    else:
        sandbox = LocalRuleSandbox(store, project_id=project_id)

    if chains and llm_client is not None:
        agent_report = WallbreakerAgentEngine(
            llm_client=llm_client,
            sandbox=sandbox,
        ).deduce_with_report(
            store,
            project_id=project_id,
            initial_chains=chains,
        )
        final_chains: tuple[AttackChain, ...] = tuple(agent_report.chains)
        probes_sent = 0
        waf_triggered = 0
        wasted_probes = 0
        unexecuted_probes = 0
        preflight_rejections = 0
        prompt_tokens = sum(r.prompt_tokens for r in agent_report.agent_runs.values())
        completion_tokens = sum(r.completion_tokens for r in agent_report.agent_runs.values())
        total_tokens = sum(r.tokens_used for r in agent_report.agent_runs.values())
        agent_turns = sum(r.steps_used for r in agent_report.agent_runs.values())
    elif chains:
        dispatcher = AsyncProbeDispatcher(sandbox, max_workers=1)
        observations: list[ExecutionObservation] = []
        try:
            for chain in chains:
                if chain.status != ChainStatus.NEEDS_SANDBOX_CHECK:
                    continue
                candidate_gates = sorted(
                    (
                        g
                        for g in chain.gates
                        if g.verdict in (GateVerdict.UNKNOWN, GateVerdict.PARTIAL)
                    ),
                    key=lambda g: g.priority if g.priority is not None else 99,
                )
                for gate in candidate_gates:
                    task = VerificationTask(
                        intent_id=f"eval:{chain.chain_id}:{gate.gate_id}",
                        chain_id=chain.chain_id,
                        gate_id=gate.gate_id,
                        stage=gate.stage,
                        kind=VerificationTaskKind.GATE_VERIFY,
                        hypothesis=chain.exploit_hypothesis,
                        project_id=project_id,
                    )
                    obs = dispatcher.execute_task(chain, task)
                    observations.append(obs)
                    if obs.outcome in (
                        ObservationOutcome.BLOCKED,
                        ObservationOutcome.TRIGGERED,
                        ObservationOutcome.INCONCLUSIVE,
                    ):
                        if obs.outcome == ObservationOutcome.BLOCKED:
                            verdict = GateVerdict.BLOCKED
                        elif obs.outcome == ObservationOutcome.TRIGGERED:
                            verdict = GateVerdict.BYPASSED
                        else:
                            verdict = GateVerdict.UNKNOWN
                        updated_gate = build_gate_from_observation(
                            chain,
                            obs,
                            default_stage=gate.stage,
                            verdict=verdict,
                            description=gate.description,
                            verification_level=verification_level_for_observation(obs),
                        )
                        for idx, existing in enumerate(chain.gates):
                            if existing.gate_id == gate.gate_id:
                                chain.gates[idx] = updated_gate
                                break
                    if chain.refresh_status() == ChainStatus.MITIGATED:
                        break
        finally:
            dispatcher.shutdown()
        tel = compute_collaboration_telemetry(
            round((time.perf_counter() - started_at) * 1000.0, 2),
            {},
            tuple(observations),
        )
        final_chains = tuple(chains)
        probes_sent = tel.probes_sent
        waf_triggered = tel.waf_triggered
        wasted_probes = tel.wasted_probes
        unexecuted_probes = tel.unexecuted_probes
        preflight_rejections = tel.preflight_rejections
        prompt_tokens = 0
        completion_tokens = 0
        total_tokens = 0
        agent_turns = 0
    else:
        final_chains = ()
        probes_sent = 0
        waf_triggered = 0
        wasted_probes = 0
        unexecuted_probes = 0
        preflight_rejections = 0
        prompt_tokens = 0
        completion_tokens = 0
        total_tokens = 0
        agent_turns = 0

    elapsed_ms = round((time.perf_counter() - started_at) * 1000.0, 2)

    if not final_chains:
        actual_status = "no_chain"
    elif any(c.status == ChainStatus.EXPLOITABLE for c in final_chains):
        actual_status = ChainStatus.EXPLOITABLE.value
    elif any(c.status == ChainStatus.NEEDS_SANDBOX_CHECK for c in final_chains):
        actual_status = ChainStatus.NEEDS_SANDBOX_CHECK.value
    else:
        actual_status = ChainStatus.MITIGATED.value

    predicted_positive = actual_status == ChainStatus.EXPLOITABLE.value
    expected = dict(case.get("expected") or {})
    expected_positive = bool(expected.get("is_positive", False))
    expected_status = str(expected.get("expected_status") or "")

    failures: list[str] = []
    if expected_status and actual_status != expected_status:
        failures.append(f"status={actual_status!r} != expected={expected_status!r}")
    if predicted_positive != expected_positive:
        failures.append(
            f"positive={predicted_positive} != expected_positive={expected_positive}"
        )

    expected_gate_id = expected.get("expected_gate_id")
    expected_gate_verdict = expected.get("expected_gate_verdict")
    gate_checked = bool(expected_gate_id and expected_gate_verdict)
    gate_matched = False
    actual_gate_verdict: str | None = None
    if gate_checked:
        for chain in final_chains:
            for gate in chain.gates:
                if gate.gate_id == expected_gate_id:
                    actual_gate_verdict = gate.verdict.value
                    if actual_gate_verdict == expected_gate_verdict:
                        gate_matched = True
        if not gate_matched:
            failures.append(
                f"gate {expected_gate_id}={actual_gate_verdict!r} != {expected_gate_verdict!r}"
            )

    if "min_waf_triggered" in expected and waf_triggered < int(expected["min_waf_triggered"]):
        failures.append(
            f"waf_triggered={waf_triggered} < min={expected['min_waf_triggered']}"
        )
    if "min_wasted_probes" in expected and wasted_probes < int(expected["min_wasted_probes"]):
        failures.append(
            f"wasted_probes={wasted_probes} < min={expected['min_wasted_probes']}"
        )
    if "max_wasted_probes" in expected and wasted_probes > int(expected["max_wasted_probes"]):
        failures.append(
            f"wasted_probes={wasted_probes} > max={expected['max_wasted_probes']}"
        )
    if "min_unexecuted_probes" in expected and unexecuted_probes < int(
        expected["min_unexecuted_probes"]
    ):
        failures.append(
            f"unexecuted_probes={unexecuted_probes} < min={expected['min_unexecuted_probes']}"
        )
    if "max_unexecuted_probes" in expected and unexecuted_probes > int(
        expected["max_unexecuted_probes"]
    ):
        failures.append(
            f"unexecuted_probes={unexecuted_probes} > max={expected['max_unexecuted_probes']}"
        )

    # S5-3 guardrail: non-empirical tiers (L0 rule / L1 twin) MUST NEVER emit SANDBOX_CONFIRMED.
    all_levels: list[VerificationLevel] = []
    for chain in final_chains:
        all_levels.append(chain.verification_level)
        for gate in chain.gates:
            all_levels.append(gate.verification_level)
    if sandbox_mode in ("local_rule", "twin") and VerificationLevel.SANDBOX_CONFIRMED in all_levels:
        failures.append(
            f"S5-3 violation: non-empirical sandbox_mode={sandbox_mode!r} emitted sandbox_confirmed"
        )
    if VerificationLevel.SANDBOX_CONFIRMED in all_levels:
        max_verification_level = VerificationLevel.SANDBOX_CONFIRMED.value
    elif VerificationLevel.LLM_DEDUCED in all_levels:
        max_verification_level = VerificationLevel.LLM_DEDUCED.value
    else:
        max_verification_level = VerificationLevel.STATIC_ANALYSIS.value

    return {
        "case_id": case_id,
        "category": category,
        "sandbox_mode": sandbox_mode,
        "max_verification_level": max_verification_level,
        "passed": not failures,
        "failures": failures,
        "expected_positive": expected_positive,
        "predicted_positive": predicted_positive,
        "expected_status": expected_status,
        "actual_status": actual_status,
        "gate_checked": gate_checked,
        "gate_matched": gate_matched,
        "probes_sent": probes_sent,
        "waf_triggered": waf_triggered,
        "wasted_probes": wasted_probes,
        "unexecuted_probes": unexecuted_probes,
        "preflight_rejections": preflight_rejections,
        "agent_turns": agent_turns,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "elapsed_ms": elapsed_ms,
    }


def _aggregate_metrics(suite_id: str, results: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(results)
    passed = sum(1 for r in results if r["passed"])
    tp = sum(1 for r in results if r["expected_positive"] and r["predicted_positive"])
    fp = sum(1 for r in results if (not r["expected_positive"]) and r["predicted_positive"])
    tn = sum(1 for r in results if (not r["expected_positive"]) and (not r["predicted_positive"]))
    fn = sum(1 for r in results if r["expected_positive"] and (not r["predicted_positive"]))

    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0

    gate_checked = sum(1 for r in results if r["gate_checked"])
    gate_matched = sum(1 for r in results if r["gate_checked"] and r["gate_matched"])
    gate_acc = round(gate_matched / gate_checked, 4) if gate_checked else 1.0

    probes_sent = sum(int(r["probes_sent"]) for r in results)
    waf_triggered = sum(int(r["waf_triggered"]) for r in results)
    wasted_probes = sum(int(r["wasted_probes"]) for r in results)
    unexecuted_probes = sum(int(r["unexecuted_probes"]) for r in results)
    waf_trigger_rate = round(waf_triggered / probes_sent, 4) if probes_sent else 0.0
    wasted_probe_rate = round(wasted_probes / probes_sent, 4) if probes_sent else 0.0

    latencies = [float(r["elapsed_ms"]) for r in results]

    by_category: dict[str, dict[str, Any]] = {}
    for cat in sorted({str(r["category"]) for r in results}):
        sub = [r for r in results if r["category"] == cat]
        by_category[cat] = {
            "total": len(sub),
            "passed": sum(1 for r in sub if r["passed"]),
            "probes_sent": sum(int(r["probes_sent"]) for r in sub),
            "waf_triggered": sum(int(r["waf_triggered"]) for r in sub),
            "wasted_probes": sum(int(r["wasted_probes"]) for r in sub),
            "unexecuted_probes": sum(int(r["unexecuted_probes"]) for r in sub),
            "elapsed_ms_p50": _percentile([float(r["elapsed_ms"]) for r in sub], 0.50),
        }

    return {
        "suite_id": suite_id,
        "summary": {
            "total_cases": total,
            "passed_cases": passed,
            "pass_rate": round(passed / total, 4) if total else 0.0,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "recall": recall,
            "precision": precision,
            "fpr": fpr,
            "gate_verdict_checked": gate_checked,
            "gate_verdict_matched": gate_matched,
            "gate_verdict_accuracy": gate_acc,
            "probes_sent": probes_sent,
            "waf_triggered": waf_triggered,
            "waf_trigger_rate": waf_trigger_rate,
            "wasted_probes": wasted_probes,
            "wasted_probe_rate": wasted_probe_rate,
            "unexecuted_probes": unexecuted_probes,
            "preflight_rejections": sum(int(r.get("preflight_rejections", 0)) for r in results),
            "agent_turns": sum(int(r.get("agent_turns", 0)) for r in results),
            "prompt_tokens": sum(int(r["prompt_tokens"]) for r in results),
            "completion_tokens": sum(int(r["completion_tokens"]) for r in results),
            "total_tokens": sum(int(r["total_tokens"]) for r in results),
            "elapsed_ms_total": round(sum(latencies), 2),
            "elapsed_ms_p50": _percentile(latencies, 0.50),
            "elapsed_ms_p95": _percentile(latencies, 0.95),
        },
        "by_category": by_category,
        "cases": results,
    }


def _load_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def build_llm_client(
    *,
    model: str = "",
    base_url: str = "",
    env_file: str = ".env.local",
) -> tuple[OpenAICompatibleClient, str]:
    file_env = _load_env_file(Path(env_file)) if env_file else {}
    resolved_url = (
        base_url
        or os.environ.get("WALLFACER_LLM_BASE_URL")
        or file_env.get("WALLFACER_LLM_BASE_URL")
        or ""
    )
    resolved_key = (
        os.environ.get("WALLFACER_LLM_API_KEY")
        or file_env.get("WALLFACER_LLM_API_KEY")
        or ""
    )
    resolved_model = (
        model
        or os.environ.get("WALLFACER_LLM_MODEL")
        or file_env.get("WALLFACER_LLM_MODEL")
        or ""
    )
    if not resolved_url or not resolved_key or not resolved_model:
        raise ValueError(
            "LLM eval requires WALLFACER_LLM_BASE_URL, WALLFACER_LLM_API_KEY, and WALLFACER_LLM_MODEL "
            "(via environment variables or --env-file)."
        )
    return (
        OpenAICompatibleClient(
            base_url=resolved_url,
            api_key=resolved_key,
            model=resolved_model,
            timeout_seconds=60.0,
        ),
        resolved_model,
    )


_ORCHESTRATION_CATEGORIES = frozenset(
    {"stall_brake", "hint_handoff", "prompt_injection_framing"}
)


def _evaluate_orchestration_case(case: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one 0-Token M13 orchestration regression case."""
    case_id = str(case["case_id"])
    category = str(case["category"])
    started_at = time.perf_counter()
    failures: list[str] = []
    expected = dict(case.get("expected") or {})
    expected_positive = True
    predicted_positive = True

    if category in ("stall_brake", "hint_handoff"):
        limit = CollaborationBudget(
            stall_round_limit=int(case["stall_round_limit"])
        ).stall_round_limit
        stall_rounds = 0
        stalled = False
        for rnd in case.get("rounds") or []:
            if rnd.get("new_anchor"):
                stall_rounds = 0
            else:
                stall_rounds += 1
                if stall_rounds >= limit:
                    stalled = True
        actual_reason = "coverage_stall" if stalled else "idle"
        if stalled != bool(expected.get("stalled")):
            failures.append(f"stalled={stalled} != expected {expected.get('stalled')}")
        if stall_rounds != int(expected.get("stall_rounds", 0)):
            failures.append(
                f"stall_rounds={stall_rounds} != expected {expected.get('stall_rounds')}"
            )
        if actual_reason != str(expected.get("completion_reason", "")):
            failures.append(
                f"completion_reason={actual_reason!r} != expected {expected.get('completion_reason')!r}"
            )
        expected_positive = bool(expected.get("stalled"))
        predicted_positive = stalled
        actual_status = actual_reason
        expected_status = str(expected.get("completion_reason", ""))
    elif category == "prompt_injection_framing":
        framed = frame_untrusted_output(
            str(case.get("payload", "")),
            worker_id=str(case.get("source", "worker")),
        )
        valid_framed = verify_framed_output(framed)
        forged_rejected = not verify_framed_output(replace(framed, nonce="deadbeef"))
        tampered_rejected = not verify_framed_output(
            replace(framed, framed_text=framed.framed_text + "\nextra")
        )
        if valid_framed != bool(expected.get("valid_framed", True)):
            failures.append(f"valid_framed={valid_framed}")
        if not (forged_rejected and tampered_rejected) and bool(
            expected.get("forged_nonce_rejected", True)
        ):
            failures.append("forged or tampered framed output was not rejected")
        predicted_positive = not failures
        actual_status = "framed_ok" if not failures else "framing_failed"
        expected_status = "framed_ok"
    else:
        failures.append(f"unknown orchestration eval category: {category!r}")
        predicted_positive = False
        actual_status = "unknown"
        expected_status = "ok"

    elapsed_ms = round((time.perf_counter() - started_at) * 1000.0, 2)
    return {
        "case_id": case_id,
        "category": category,
        "sandbox_mode": "zero_token_orchestration",
        "max_verification_level": VerificationLevel.STATIC_ANALYSIS.value,
        "passed": not failures,
        "failures": failures,
        "expected_positive": expected_positive,
        "predicted_positive": predicted_positive,
        "expected_status": expected_status,
        "actual_status": actual_status,
        "gate_checked": False,
        "gate_matched": False,
        "probes_sent": 0,
        "waf_triggered": 0,
        "wasted_probes": 0,
        "unexecuted_probes": 0,
        "preflight_rejections": 0,
        "agent_turns": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "elapsed_ms": elapsed_ms,
    }


def _normalize_skills_mode(skills_mode: str) -> tuple[str, str]:
    """Return ``(display_mode, env_value)`` for ``WALLFACER_PLAYBOOKS`` scoping."""
    raw = skills_mode.strip()
    low = raw.lower()
    if not low or low == "all":
        return "all", "all"
    if low in {"off", "none", "0", "false"}:
        return "off", "none"
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if not parts:
        return "all", "all"
    normalized = ",".join(parts)
    return normalized, normalized


def compute_skill_uplift_delta(
    with_skills: dict[str, Any],
    without_skills: dict[str, Any],
) -> dict[str, Any]:
    """Compute Recall/Precision/FPR/Steps deltas comparing skills ON vs. OFF."""
    on_s = dict(with_skills.get("summary") or {})
    off_s = dict(without_skills.get("summary") or {})
    return {
        "skills_mode": str(with_skills.get("skills_mode") or "all"),
        "recall_delta": round(float(on_s.get("recall", 0.0)) - float(off_s.get("recall", 0.0)), 4),
        "precision_delta": round(
            float(on_s.get("precision", 0.0)) - float(off_s.get("precision", 0.0)), 4
        ),
        "fpr_delta": round(float(on_s.get("fpr", 0.0)) - float(off_s.get("fpr", 0.0)), 4),
        "steps_delta": int(on_s.get("agent_turns", 0)) - int(off_s.get("agent_turns", 0)),
        "total_tokens_delta": int(on_s.get("total_tokens", 0)) - int(off_s.get("total_tokens", 0)),
        "passed_cases_delta": int(on_s.get("passed_cases", 0)) - int(off_s.get("passed_cases", 0)),
    }


def run_suite(
    suite_path: Path,
    *,
    llm_client: LLMClient | None = None,
    llm_model: str = "",
    skills_mode: str = "all",
) -> dict[str, Any]:
    """Execute all cases in ``suite_path`` and return structured metrics."""
    display_mode, env_value = _normalize_skills_mode(skills_mode)
    raw = json.loads(suite_path.read_text(encoding="utf-8"))
    suite_id = str(raw.get("suite_id") or suite_path.stem)
    cases = list(raw.get("cases") or [])
    results: list[dict[str, Any]] = []
    prev_env = os.environ.get(PLAYBOOK_ENV_VAR)
    os.environ[PLAYBOOK_ENV_VAR] = env_value
    try:
        with _LocalEvalStubServer() as stub_server:
            for case in cases:
                if str(case.get("category") or "") in _ORCHESTRATION_CATEGORIES:
                    results.append(_evaluate_orchestration_case(case))
                else:
                    results.append(_evaluate_case(case, stub_server, llm_client=llm_client))
    finally:
        if prev_env is None:
            os.environ.pop(PLAYBOOK_ENV_VAR, None)
        else:
            os.environ[PLAYBOOK_ENV_VAR] = prev_env
    report = _aggregate_metrics(suite_id, results)
    report["skills_mode"] = display_mode
    if llm_model:
        report["llm_model"] = llm_model
    return report


def compare_against_baseline(
    current: dict[str, Any],
    baseline: dict[str, Any],
) -> tuple[bool, list[str], dict[str, Any]]:
    """Compare current metrics against baseline and report any regression."""
    cur = dict(current.get("summary") or {})
    base = dict(baseline.get("summary") or {})
    regressions: list[str] = []

    if int(cur.get("passed_cases", 0)) < int(cur.get("total_cases", 0)):
        regressions.append(
            f"failed_cases={int(cur.get('total_cases', 0)) - int(cur.get('passed_cases', 0))}"
        )
    if float(cur.get("recall", 0.0)) < float(base.get("recall", 0.0)):
        regressions.append(f"recall regressed: {cur.get('recall')} < {base.get('recall')}")
    if float(cur.get("fpr", 1.0)) > float(base.get("fpr", 1.0)):
        regressions.append(f"fpr regressed: {cur.get('fpr')} > {base.get('fpr')}")
    if float(cur.get("gate_verdict_accuracy", 0.0)) < float(
        base.get("gate_verdict_accuracy", 0.0)
    ):
        regressions.append(
            f"gate_verdict_accuracy regressed: {cur.get('gate_verdict_accuracy')} < {base.get('gate_verdict_accuracy')}"
        )

    deltas = {
        "recall_delta": round(float(cur.get("recall", 0.0)) - float(base.get("recall", 0.0)), 4),
        "fpr_delta": round(float(cur.get("fpr", 0.0)) - float(base.get("fpr", 0.0)), 4),
        "gate_accuracy_delta": round(
            float(cur.get("gate_verdict_accuracy", 0.0))
            - float(base.get("gate_verdict_accuracy", 0.0)),
            4,
        ),
        "wasted_probe_rate_delta": round(
            float(cur.get("wasted_probe_rate", 0.0)) - float(base.get("wasted_probe_rate", 0.0)),
            4,
        ),
        "unexecuted_probes_delta": (
            int(cur.get("unexecuted_probes", 0)) - int(base.get("unexecuted_probes", 0))
        ),
        "total_tokens_delta": int(cur.get("total_tokens", 0)) - int(base.get("total_tokens", 0)),
    }
    return (not regressions), regressions, deltas


def _render_markdown(report: dict[str, Any], diff_info: dict[str, Any] | None = None) -> str:
    s = report["summary"]
    lines = [
        f"# Evaluation Report: `{report['suite_id']}`",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Cases Passed | {s['passed_cases']} / {s['total_cases']} ({s['pass_rate'] * 100:.1f}%) |",
        f"| TP / FP / TN / FN | {s['tp']} / {s['fp']} / {s['tn']} / {s['fn']} |",
        f"| Recall | {s['recall']:.4f} |",
        f"| Precision | {s['precision']:.4f} |",
        f"| False Positive Rate (FPR) | {s['fpr']:.4f} |",
        f"| Gate Verdict Accuracy | {s['gate_verdict_matched']} / {s['gate_verdict_checked']} ({s['gate_verdict_accuracy']:.4f}) |",
        f"| Probes Sent / WAF Triggered | {s['probes_sent']} / {s['waf_triggered']} ({s['waf_trigger_rate'] * 100:.1f}%) |",
        f"| Wasted Probes | {s['wasted_probes']} ({s['wasted_probe_rate'] * 100:.1f}%) |",
        f"| Unexecuted Probes | {s['unexecuted_probes']} |",
        f"| Tokens (prompt / completion / total) | {s['prompt_tokens']} / {s['completion_tokens']} / {s['total_tokens']} |",
        f"| Latency (total / P50 / P95 ms) | {s['elapsed_ms_total']} / {s['elapsed_ms_p50']} / {s['elapsed_ms_p95']} |",
        f"| Skills Mode | `{report.get('skills_mode', 'all')}` |",
        "",
        "## Category Breakdown",
        "",
        "| Category | Passed | Probes Sent | WAF Triggered | Wasted Probes | Unexecuted Probes | P50 (ms) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for cat, item in report["by_category"].items():
        lines.append(
            f"| `{cat}` | {item['passed']}/{item['total']} | {item['probes_sent']} | "
            f"{item['waf_triggered']} | {item['wasted_probes']} | {item['unexecuted_probes']} | {item['elapsed_ms_p50']} |"
        )
    failed = [c for c in report["cases"] if not c["passed"]]
    if failed:
        lines.extend(["", "## Failed Cases", ""])
        for c in failed:
            lines.append(f"- `{c['case_id']}`: {'; '.join(c['failures'])}")
    if diff_info is not None:
        lines.extend(
            [
                "",
                "## Baseline Comparison",
                "",
                f"- Regression Check: **{'PASS' if diff_info['ok'] else 'FAIL'}**",
                f"- Deltas: `{json.dumps(diff_info['deltas'], ensure_ascii=False)}`",
            ]
        )
        if diff_info["regressions"]:
            lines.append(f"- Regressions: `{diff_info['regressions']}`")
    uplift = report.get("skill_uplift_delta")
    if isinstance(uplift, dict):
        lines.extend(
            [
                "",
                "## Skill Uplift Delta",
                "",
                f"- Mode vs. `off`: `{uplift.get('skills_mode', 'all')}`",
                f"- Recall / Precision / FPR Delta: `{uplift['recall_delta']:+.4f}` / `{uplift['precision_delta']:+.4f}` / `{uplift['fpr_delta']:+.4f}`",
                f"- Steps / Tokens / Passed Delta: `{uplift['steps_delta']:+d}` / `{uplift['total_tokens_delta']:+d}` / `{uplift['passed_cases_delta']:+d}`",
            ]
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for running the quantitative evaluation benchmark."""
    parser = argparse.ArgumentParser(description="Run Cyber Wallfacer evaluation suite.")
    parser.add_argument(
        "--suite",
        default="benchmarks/eval/cases.json",
        help="Path to evaluation suite JSON (default: benchmarks/eval/cases.json).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument("--output", default="", help="Optional output file path.")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON path to diff against.")
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit non-zero when any case fails or metrics regress below baseline.",
    )
    parser.add_argument(
        "--use-llm",
        action="store_true",
        help="Enable ThreatStrategistAgent LLM collaboration during evaluation (S3-6).",
    )
    parser.add_argument("--llm-model", default="", help="Override LLM model ID when --use-llm is set.")
    parser.add_argument(
        "--llm-base-url", default="", help="Override OpenAI-compatible base URL when --use-llm is set."
    )
    parser.add_argument(
        "--env-file",
        default=".env.local",
        help="Optional dotenv file for LLM credentials (default: .env.local).",
    )
    parser.add_argument(
        "--skills-mode",
        default="all",
        help="Pluggable skill selector: 'all', 'off', or comma-separated skill names (default: all).",
    )
    parser.add_argument(
        "--ablate-skills",
        action="store_true",
        help="Run an additional skills=off baseline pass and report Skill Uplift Delta.",
    )
    args = parser.parse_args(argv)

    llm_client: LLMClient | None = None
    llm_model = ""
    if args.use_llm:
        try:
            llm_client, llm_model = build_llm_client(
                model=args.llm_model,
                base_url=args.llm_base_url,
                env_file=args.env_file,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    try:
        report = run_suite(
            Path(args.suite),
            llm_client=llm_client,
            llm_model=llm_model,
            skills_mode=args.skills_mode,
        )
        if args.ablate_skills:
            baseline_off = run_suite(
                Path(args.suite),
                llm_client=llm_client,
                llm_model=llm_model,
                skills_mode="off",
            )
            report["ablation_off_summary"] = dict(baseline_off["summary"])
            report["skill_uplift_delta"] = compute_skill_uplift_delta(report, baseline_off)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: cannot run eval suite: {exc}", file=sys.stderr)
        return 2
    diff_info: dict[str, Any] | None = None
    total_cases = int(report["summary"]["total_cases"])
    ok = total_cases > 0 and report["summary"]["passed_cases"] == total_cases

    if args.baseline:
        try:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Error: cannot load baseline: {exc}", file=sys.stderr)
            return 2
        cmp_ok, regressions, deltas = compare_against_baseline(report, baseline)
        ok = ok and cmp_ok
        diff_info = {"ok": cmp_ok, "regressions": regressions, "deltas": deltas}
        report["baseline_diff"] = diff_info

    rendered = (
        json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.format == "json"
        else _render_markdown(report, diff_info=diff_info)
    )
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.fail_on_regression and not ok:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
