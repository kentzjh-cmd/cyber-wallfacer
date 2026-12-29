"""Independent single-turn Critic review pass for agent-discovered code findings.

Separates discovery from verdict verification: newly anchored ``CODE_SINK`` nodes
without live ``HttpReceipt`` proof undergo a sceptical trust-boundary review
(deterministic bootstrap/operator-env checks plus optional single-turn LLM critic)
before keeping ``code_confirmed`` status.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.agentcore import LLMClient, Redactor, RegexRedactor
from wallfacer.guardrails import (
    DEFAULT_MAX_FILE_BYTES,
    canonical_finding_key,
    evaluate_finding_confidence,
    is_bootstrap_or_operator_env_path,
    is_refuted_finding_node,
    normalize_roots,
    resolve_confined_path,
)
from wallfacer.models import NodeType, ReviewStatus, SecurityNode

_VALID_CRITIC_VERDICTS: frozenset[str] = frozenset({"confirmed", "hardening", "false_positive"})
_JSON_OBJ_RE = re.compile(r"\{.*\}", re.DOTALL)

_CRITIC_SYSTEM_PROMPT = (
    "You are an independent, sceptical blue-team security reviewer (Critic). "
    "Evaluate whether a reported code finding is a real exploitable vulnerability, "
    "a defensive hardening note, or a false positive. Check strictly:\n"
    "1. Trust boundary: is the input attacker-controlled external input, or a trusted "
    "operator/container bootstrap environment variable (e.g., env.sh, entrypoint, Dockerfile)?\n"
    "2. Constant & guard semantics: verify whether referenced constants are hashes vs cleartext, "
    "and whether surrounding auth/validation checks already block exploitation.\n"
    "3. Reachability & impact: is the code path actually exposed with concrete security impact?\n"
    "Respond ONLY with a single JSON object:\n"
    '{"verdict":"confirmed"|"hardening"|"false_positive",'
    '"trust_boundary":"external|internal|operator_env|unknown",'
    '"reason":"concise evidence-backed justification"}'
)


@dataclass(frozen=True, slots=True)
class CriticVerdict:
    """Recorded Critic judgment for one candidate finding node."""

    node_id: str
    verdict: str
    evidence_tier: str
    calibrated_confidence: float
    trust_boundary: str = "unknown"
    reason: str = ""
    source: str = "deterministic"


@dataclass(frozen=True, slots=True)
class CriticReviewReport:
    """Aggregate outcome of a ``FindingCritic.review_nodes`` pass."""

    reviewed_count: int = 0
    confirmed_count: int = 0
    hardening_count: int = 0
    false_positive_count: int = 0
    skipped_count: int = 0
    verdicts: tuple[CriticVerdict, ...] = ()


def _parse_critic_json(raw_text: str) -> dict[str, Any] | None:
    text = str(raw_text or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except ValueError:
        pass
    match = _JSON_OBJ_RE.search(text)
    if match:
        try:
            parsed = json.loads(match.group(0))
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            return None
    return None


def _read_bounded_context(
    roots: tuple[Path, ...],
    file_path: str,
    start_line: int,
    end_line: int,
    *,
    redactor: Redactor,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> str:
    if not file_path:
        return ""
    try:
        candidate, _ = resolve_confined_path(roots, file_path)
        if not candidate.is_file() or candidate.stat().st_size > max_file_bytes:
            return ""
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:  # noqa: BLE001
        return ""
    lo = max(1, (start_line or 1) - 5)
    hi = min(len(lines), max(lo, (end_line or start_line or 1) + 5))
    numbered = [f"{i}: {lines[i - 1]}" for i in range(lo, hi + 1)]
    return redactor.redact_text("\n".join(numbered)[:4_000])


class FindingCritic:
    """Single-turn sceptical review pass assigning objective confidence tiers."""

    def review_nodes(
        self,
        store: Any,
        project_id: str,
        candidate_node_ids: Sequence[str],
        *,
        workspace_root: str | Path,
        allowed_roots: Sequence[str | Path] | None = None,
        llm_client: LLMClient | None = None,
        redactor: Redactor | None = None,
        max_candidates: int = 12,
    ) -> CriticReviewReport:
        """Review candidate agent-discovered ``CODE_SINK`` nodes and persist verdicts."""
        active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        roots = normalize_roots(workspace_root, allowed_roots)
        verdicts: list[CriticVerdict] = []
        confirmed = 0
        hardening = 0
        false_pos = 0
        skipped = 0
        llm_budget = max(0, int(max_candidates))

        for node_id in candidate_node_ids:
            node = store.get_node(node_id, project_id=project_id)
            if node is None or node.node_type != NodeType.CODE_SINK:
                skipped += 1
                continue
            attrs = dict(node.attributes or {})
            if is_refuted_finding_node(node) or attrs.get("critic_reviewed") is True:
                skipped += 1
                continue
            conf_info = evaluate_finding_confidence(node)
            if conf_info["evidence_tier"] == "runtime_proven":
                skipped += 1
                continue

            file_path = str(attrs.get("file") or attrs.get("file_path") or "")
            start_line = int(attrs.get("line") or attrs.get("start_line") or 0)
            end_line = int(attrs.get("end_line") or start_line or 0)
            verdict_str = ""
            trust_boundary = "unknown"
            reason = ""
            source = "deterministic"

            if is_bootstrap_or_operator_env_path(file_path):
                verdict_str = "hardening"
                trust_boundary = "operator_env"
                reason = (
                    "Container/bootstrap script driven by trusted operator environment; "
                    "downgraded from vulnerability to hardening hypothesis."
                )
            elif llm_client is not None and llm_budget > 0:
                llm_budget -= 1
                snippet = _read_bounded_context(
                    roots, file_path, start_line, end_line, redactor=active_redactor
                )
                payload = {
                    "node_id": node.node_id,
                    "title": active_redactor.redact_text(str(node.name or "")),
                    "vuln_type": str(attrs.get("vuln_type") or ""),
                    "file": file_path,
                    "lines": f"{start_line}-{end_line}",
                    "summary": active_redactor.redact_text(
                        str(attrs.get("agent_summary") or attrs.get("message") or "")[:600]
                    ),
                    "snippet": snippet,
                }
                try:
                    resp = llm_client.complete(
                        [
                            {"role": "system", "content": _CRITIC_SYSTEM_PROMPT},
                            {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
                        ],
                        tools=None,
                    )
                    parsed = _parse_critic_json(str(resp.get("content") or ""))
                    if parsed is not None:
                        cand_verdict = str(parsed.get("verdict") or "").strip().lower()
                        if cand_verdict in _VALID_CRITIC_VERDICTS:
                            verdict_str = cand_verdict
                            trust_boundary = str(parsed.get("trust_boundary") or "unknown")[:40]
                            reason = active_redactor.redact_text(
                                str(parsed.get("reason") or "").strip()
                            )[:300]
                            source = "llm_critic"
                except Exception:  # noqa: BLE001
                    verdict_str = ""

            if not verdict_str:
                # Deterministic fallback: keep unreviewed claims as hardening_hypothesis (0.65).
                verdict_str = (
                    "confirmed"
                    if conf_info["evidence_tier"] == "code_confirmed"
                    else "hardening"
                )
                reason = reason or "No independent LLM critic verdict; graded by hard evidence."

            attrs["critic_reviewed"] = True
            attrs["critic_verdict"] = verdict_str
            attrs["critic_trust_boundary"] = trust_boundary
            attrs["critic_reason"] = reason
            attrs["critic_source"] = source
            attrs["canonical_key"] = canonical_finding_key(node)
            review_status = node.review_status
            if verdict_str == "false_positive":
                review_status = ReviewStatus.REFUTED
                attrs["suppressed"] = True
                attrs["false_positive"] = True
                attrs["review_status"] = "false_positive"
                false_pos += 1
            elif verdict_str == "hardening":
                hardening += 1
            else:
                confirmed += 1

            prelim = SecurityNode(
                node_id=node.node_id,
                node_type=node.node_type,
                layer=node.layer,
                name=node.name,
                attributes=attrs,
                project_id=project_id,
                attr_owners=node.attr_owners,
                evidence=node.evidence,
                provenance=node.provenance,
                review_status=review_status,
                layered_anchors=node.layered_anchors,
            )
            graded = evaluate_finding_confidence(prelim)
            attrs["evidence_tier"] = graded["evidence_tier"]
            attrs["calibrated_confidence"] = graded["calibrated_confidence"]
            store.upsert_node(
                SecurityNode(
                    node_id=node.node_id,
                    node_type=node.node_type,
                    layer=node.layer,
                    name=node.name,
                    attributes=attrs,
                    project_id=project_id,
                    attr_owners=node.attr_owners,
                    evidence=node.evidence,
                    provenance=node.provenance,
                    review_status=review_status,
                    layered_anchors=node.layered_anchors,
                )
            )
            verdicts.append(
                CriticVerdict(
                    node_id=node.node_id,
                    verdict=verdict_str,
                    evidence_tier=str(graded["evidence_tier"]),
                    calibrated_confidence=float(graded["calibrated_confidence"]),
                    trust_boundary=trust_boundary,
                    reason=reason,
                    source=source,
                )
            )

        return CriticReviewReport(
            reviewed_count=len(verdicts),
            confirmed_count=confirmed,
            hardening_count=hardening,
            false_positive_count=false_pos,
            skipped_count=skipped,
            verdicts=tuple(verdicts),
        )


__all__ = [
    "CriticReviewReport",
    "CriticVerdict",
    "FindingCritic",
]
