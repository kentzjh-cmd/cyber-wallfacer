"""OpenVEX v0.2.0 serializer enforcing anti-hallucination evidence grading."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from wallfacer.cli.sarif import _resolve_chain_evidence_tier
from wallfacer.guardrails import RegexRedactor
from wallfacer.models import AttackChain, ChainStatus, EpistemicState, VerificationLevel

if TYPE_CHECKING:
    from wallfacer.workspace import WorkspaceStatus

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _extract_purl(obj: Any) -> str:
    if isinstance(obj, Mapping):
        attrs = obj.get("attributes")
        raw = (attrs.get("purl") if isinstance(attrs, Mapping) else None) or obj.get("purl")
        return str(raw or "").strip()
    attrs = getattr(obj, "attributes", None)
    return str(attrs.get("purl") or "").strip() if isinstance(attrs, Mapping) else str(getattr(obj, "purl", "") or "").strip()


def _index_node_purls(graph_nodes: Mapping[str, Any] | Sequence[Any] | None) -> dict[str, str]:
    purls: dict[str, str] = {}
    if isinstance(graph_nodes, Mapping):
        for nid, node in graph_nodes.items():
            if purl := _extract_purl(node):
                purls[str(nid)] = purl
    elif isinstance(graph_nodes, Sequence) and not isinstance(graph_nodes, (str, bytes)):
        for node in graph_nodes:
            nid = str(node.get("node_id") or "") if isinstance(node, Mapping) else str(getattr(node, "node_id", "") or "")
            if nid and (purl := _extract_purl(node)):
                purls[nid] = purl
    return purls


def _products_for_nodes(node_ids: Sequence[str | None], project_id: str, node_purls: Mapping[str, str], explicit_purl: str = "") -> list[dict[str, str]]:
    if explicit_purl.strip():
        return [{"@id": explicit_purl.strip()}]
    for nid in node_ids:
        if nid and (purl := node_purls.get(nid)):
            return [{"@id": purl}]
    return [{"@id": f"pkg:wallfacer/{project_id}"}]


def _has_runtime_mitigation_proof(chain: AttackChain) -> bool:
    if any(ev.raw_ref for ev in chain.closure_evidences):
        return True
    if chain.verification_level == VerificationLevel.SANDBOX_CONFIRMED and chain.status in (ChainStatus.CLOSED, ChainStatus.MITIGATED):
        return True
    return any(g.resolved_epistemic_state == EpistemicState.VERIFIED and any(ev.raw_ref for ev in g.evidences) for g in chain.ordered_gates())


def _has_code_unreachable_proof(chain: AttackChain) -> bool:
    return any(
        ("unused_in_code" in ev.summary.lower() or "cve-code-reachability" in ev.source.lower())
        and ("unused" in ev.summary.lower() or "not imported" in ev.summary.lower())
        for gate in chain.ordered_gates()
        for ev in gate.evidences
    )


def _classify_chain_vex(chain: AttackChain) -> tuple[str, str, str]:
    """Return ``(status, justification, impact_statement)`` strictly from epistemic evidence.

    Pure static ``CONFIGURED`` posture MUST NEVER emit ``not_affected``; it
    degrades conservatively to ``under_investigation``.
    """
    tier = _resolve_chain_evidence_tier(chain)
    if chain.status == ChainStatus.EXPLOITABLE:
        return ("affected", "", f"Chain '{chain.chain_id}' is exploitable ({tier}).")
    if chain.status in (ChainStatus.CLOSED, ChainStatus.MITIGATED):
        if _has_runtime_mitigation_proof(chain):
            return ("not_affected", "inline_mitigations_already_exist", f"Chain '{chain.chain_id}' mitigated/closed with verified runtime receipt proof.")
        if _has_code_unreachable_proof(chain):
            return ("not_affected", "vulnerable_code_not_in_execute_path", f"Chain '{chain.chain_id}' confirmed unused in application code.")
        return (
            "under_investigation",
            "",
            (
                f"Chain '{chain.chain_id}' has static posture only ({tier}); "
                "refusing to emit not_affected without verified runtime or code-reachability proof."
            ),
        )
    if tier == "runtime_proven" and chain.status != ChainStatus.NEEDS_SANDBOX_CHECK:
        return ("affected", "", f"Chain '{chain.chain_id}' has runtime-proven evidence ({tier}).")
    return ("under_investigation", "", f"Chain '{chain.chain_id}' awaits verification ({chain.status.value}, {tier}).")


def _vuln_id_for_chain(chain: AttackChain) -> str:
    if chain.target_node_id.startswith("cve:"):
        for part in chain.target_node_id.split(":"):
            if part.upper().startswith("CVE-"):
                return part.upper()
    if chain.exploit_hypothesis and chain.exploit_hypothesis.vuln_type:
        return f"WALLFACER-{chain.exploit_hypothesis.vuln_type.upper()}"
    return chain.chain_id


def chains_to_openvex(
    status: WorkspaceStatus,
    chains: Sequence[AttackChain],
    *,
    cve_assessments: Sequence[Any] | None = None,
    graph_nodes: Mapping[str, Any] | Sequence[Any] | None = None,
    author: str = "Cyber Wallfacer",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Convert ``AttackChain`` objects (and optional CVE assessments) to OpenVEX v0.2.0."""
    redactor = RegexRedactor()
    ts = timestamp or _utc_now_iso()
    node_purls = _index_node_purls(graph_nodes)
    statements: list[dict[str, Any]] = []
    seen_targets: set[str] = set()

    for chain in chains:
        vex_status, justification, impact = _classify_chain_vex(chain)
        seen_targets.add(chain.target_node_id)
        products = _products_for_nodes([chain.target_node_id, chain.anchor_node_id, *reversed(chain.path_node_ids)], status.project_id, node_purls)
        stmt: dict[str, Any] = {
            "vulnerability": {"name": _vuln_id_for_chain(chain)},
            "products": products,
            "status": vex_status,
            "timestamp": ts,
            "impact_statement": impact,
            "status_notes": f"chain_id={chain.chain_id};evidence_tier={_resolve_chain_evidence_tier(chain)}",
        }
        if vex_status == "not_affected" and justification:
            stmt["justification"] = justification
        if vex_status == "affected":
            stmt["action_statement"] = f"Remediate chain '{chain.chain_id}' before deploying '{status.project_id}'."
        statements.append(stmt)

    for assessment in cve_assessments or ():
        cve_node_id = str(getattr(assessment, "cve_node_id", "") or "")
        if cve_node_id in seen_targets:
            continue
        cve_id = str(getattr(assessment, "cve_id", "") or cve_node_id)
        r_status = str(getattr(assessment, "reachability_status", "") or "").lower()
        products = _products_for_nodes(
            [cve_node_id, str(getattr(assessment, "workload_node_id", "") or "")],
            status.project_id,
            node_purls,
            explicit_purl=str(getattr(assessment, "purl", "") or ""),
        )
        if r_status == "unused_in_code":
            stmt = {
                "vulnerability": {"name": cve_id},
                "products": products,
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "timestamp": ts,
                "impact_statement": f"{cve_id} verified unused_in_code by cve_verifier.",
            }
        elif r_status in ("reachable_in_code", "runtime_precondition_met"):
            stmt = {
                "vulnerability": {"name": cve_id},
                "products": products,
                "status": "affected",
                "action_statement": f"Upgrade package for {cve_id}.",
                "timestamp": ts,
                "impact_statement": f"{cve_id} confirmed {r_status} by cve_verifier.",
            }
        else:
            stmt = {
                "vulnerability": {"name": cve_id},
                "products": products,
                "status": "under_investigation",
                "timestamp": ts,
                "impact_statement": f"{cve_id} reachability status={r_status or 'unverified'}.",
            }
        statements.append(stmt)

    return redactor.redact_mapping(
        {
            "@context": OPENVEX_CONTEXT,
            "@id": f"https://wallfacer.local/vex/{status.project_id}/{ts}",
            "author": author,
            "timestamp": ts,
            "version": 1,
            "statements": statements,
        }
    )


__all__ = ["OPENVEX_CONTEXT", "chains_to_openvex"]
