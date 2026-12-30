"""Objective finding confidence grading, refutation detection, and canonical deduplication.

Pure Layer-1 guardrail module (stdlib + ``wallfacer.models`` only). Separates
mechanical anchor existence from epistemic confidence and merges duplicate
agent-anchored / stateful findings emitted across rounds or tools.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from enum import Enum
from typing import Any

from wallfacer.models import ReviewStatus, SecurityNode


class EvidenceTier(str, Enum):
    """Objective evidence-strength tier replacing self-reported LLM confidence."""

    RUNTIME_PROVEN = "runtime_proven"
    CODE_CONFIRMED = "code_confirmed"
    HARDENING_HYPOTHESIS = "hardening_hypothesis"
    REFUTED = "refuted"


_TIER_PRIORITY: dict[str, int] = {
    EvidenceTier.RUNTIME_PROVEN.value: 3,
    EvidenceTier.CODE_CONFIRMED.value: 2,
    EvidenceTier.HARDENING_HYPOTHESIS.value: 1,
    EvidenceTier.REFUTED.value: 0,
}

_REFUTED_TITLE_PREFIXES: tuple[str, ...] = (
    "refuted:",
    "refuted -",
    "refuted —",
    "corrected:",
    "correction:",
    "not exploitable:",
    "mitigated:",
)

_REFUTED_SUFFIX_RE = re.compile(
    r"(?:\(\s*(?:refuted|mitigated|false\s+positive|not\s+exploitable)\s*\)"
    r"|\[\s*(?:refuted|mitigated|false\s+positive|not\s+exploitable)\s*\])\s*$",
    re.IGNORECASE,
)

_RUNTIME_REFUTED_PHRASES: tuple[str, ...] = (
    "unreachable at runtime",
    "unreachable via perimeter",
    "unreachable through the deployed perimeter",
    "not exploitable at runtime",
    "mitigated at runtime",
    "disabled in this deployment",
)

_BOOTSTRAP_PATH_RE = re.compile(
    r"(?:^|/)(?:env\.sh|[^/]*entrypoint[^/]*\.sh|dockerfile(?:\.[^/]+)?|"
    r"docker-compose[^/]*\.ya?ml)$",
    re.IGNORECASE,
)


def is_refuted_text(title: str, summary: str = "") -> bool:
    """Return ``True`` if a finding title/summary explicitly marks it refuted or runtime-mitigated."""
    t_low = str(title or "").strip().lower()
    if t_low.startswith(_REFUTED_TITLE_PREFIXES) or _REFUTED_SUFFIX_RE.search(t_low):
        return True
    s_low = str(summary or "").strip().lower()
    if s_low.startswith(_REFUTED_TITLE_PREFIXES):
        return True
    return any(phrase in t_low or phrase in s_low for phrase in _RUNTIME_REFUTED_PHRASES)


def is_refuted_finding_node(node: SecurityNode) -> bool:
    """Return ``True`` when a graph node represents a refuted or suppressed finding."""
    if node.review_status == ReviewStatus.REFUTED:
        return True
    attrs = node.attributes or {}
    if attrs.get("suppressed") is True or attrs.get("false_positive") is True:
        return True
    if str(attrs.get("review_status") or "").strip().lower() in ("false_positive", "refuted"):
        return True
    if str(attrs.get("evidence_grade") or "").strip().lower() == "refuted":
        return True
    if str(attrs.get("verdict") or "").strip().lower() == "refuted":
        return True
    if str(attrs.get("critic_verdict") or "").strip().lower() == "false_positive":
        return True
    return is_refuted_text(str(node.name or ""))


def is_bootstrap_or_operator_env_path(file_path: str) -> bool:
    """Return ``True`` for container build/bootstrap scripts driven by trusted operator env."""
    norm = str(file_path or "").strip().replace("\\", "/").removeprefix("./")
    if not norm:
        return False
    return bool(_BOOTSTRAP_PATH_RE.search(norm))


def normalize_finding_path(file_path: str) -> str:
    """Canonicalize repo-relative paths across workspace-prefixed and repo-prefixed anchors."""
    norm = str(file_path or "").strip().replace("\\", "/").removeprefix("./")
    for marker in ("/repos/", "/sources/code/"):
        if marker in norm:
            return norm.split(marker, 1)[1]
    for prefix in ("repos/", "sources/code/"):
        if norm.startswith(prefix):
            return norm[len(prefix) :]
    return norm


def normalize_finding_vuln_type(raw_vuln: str) -> str:
    """Normalize vulnerability labels, collapsing empty/unknown values to ``generic``."""
    cleaned = str(raw_vuln or "").strip().lower()
    if not cleaned or cleaned == "unknown":
        return "generic"
    return cleaned


def canonical_location_bucket(file_path: str, line: int) -> str:
    """Return a canonical ``path:line_bucket`` coordinate (5-line window)."""
    norm = normalize_finding_path(file_path)
    if not norm:
        return ""
    try:
        line_no = max(0, int(line or 0))
    except (TypeError, ValueError):
        line_no = 0
    bucket = (line_no // 5) * 5
    return f"{norm}:{bucket}"


def canonical_finding_key_from_parts(
    *,
    file_path: str = "",
    line: int = 0,
    vuln_type: str = "",
    entry_point: str = "",
    fallback_id: str = "",
) -> str:
    """Build a canonical deduplication key from finding location and type fields."""
    loc_bucket = canonical_location_bucket(file_path, line)
    norm_vuln = normalize_finding_vuln_type(vuln_type)
    if loc_bucket:
        return f"{loc_bucket}:{norm_vuln}"
    ep = str(entry_point or "").strip().lower()
    if ep:
        return f"entry:{ep}:{norm_vuln}"
    return str(fallback_id or "").strip()


def canonical_finding_key(node: SecurityNode) -> str:
    """Compute a stable cross-round, cross-tool canonical key for a finding node."""
    attrs = node.attributes or {}
    file_path = str(attrs.get("file") or attrs.get("file_path") or attrs.get("hint_file") or "")
    raw_line = attrs.get("line") or attrs.get("start_line") or attrs.get("hint_line") or 0
    try:
        line_no = int(raw_line)
    except (TypeError, ValueError):
        line_no = 0
    return canonical_finding_key_from_parts(
        file_path=file_path,
        line=line_no,
        vuln_type=str(attrs.get("vuln_type") or ""),
        entry_point=str(attrs.get("entry_point") or ""),
        fallback_id=str(node.node_id or ""),
    )


def evaluate_finding_confidence(node: SecurityNode) -> dict[str, Any]:
    """Compute objective ``evidence_tier``, ``calibrated_confidence``, and ``needs_critic``."""
    attrs = node.attributes or {}
    raw_receipts = attrs.get("receipt_ids")
    has_receipts = isinstance(raw_receipts, (list, tuple)) and any(bool(r) for r in raw_receipts)
    file_path = str(attrs.get("file") or attrs.get("file_path") or attrs.get("hint_file") or "")
    critic_verdict = str(attrs.get("critic_verdict") or "").strip().lower()

    if is_refuted_finding_node(node):
        return {
            "evidence_tier": EvidenceTier.REFUTED.value,
            "calibrated_confidence": 0.0,
            "needs_critic": False,
        }
    if has_receipts:
        return {
            "evidence_tier": EvidenceTier.RUNTIME_PROVEN.value,
            "calibrated_confidence": 0.95,
            "needs_critic": False,
        }
    if critic_verdict == "hardening" or (
        is_bootstrap_or_operator_env_path(file_path) and critic_verdict != "confirmed"
    ):
        return {
            "evidence_tier": EvidenceTier.HARDENING_HYPOTHESIS.value,
            "calibrated_confidence": 0.50,
            "needs_critic": False,
        }
    if critic_verdict == "confirmed" or bool(attrs.get("review_evidence")):
        return {
            "evidence_tier": EvidenceTier.CODE_CONFIRMED.value,
            "calibrated_confidence": 0.85,
            "needs_critic": False,
        }
    return {
        "evidence_tier": EvidenceTier.HARDENING_HYPOTHESIS.value,
        "calibrated_confidence": 0.65,
        "needs_critic": True,
    }


def _merge_unique_strings(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        s = str(item or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def deduplicate_agent_findings(entries: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse duplicate findings sharing a canonical key (and generic/specific same-bucket pairs)."""
    # First assign a grouping key, folding ``:generic`` entries into a specific sibling in the same bucket.
    specific_by_bucket: dict[str, str] = {}
    for entry in entries:
        key = str(entry.get("canonical_key") or entry.get("node_id") or "")
        if ":" in key and not key.startswith("entry:"):
            bucket, vuln = key.rsplit(":", 1)
            if vuln != "generic" and bucket not in specific_by_bucket:
                specific_by_bucket[bucket] = key

    groups: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        raw_key = str(entry.get("canonical_key") or entry.get("node_id") or "")
        group_key = raw_key
        if ":" in raw_key and not raw_key.startswith("entry:"):
            bucket, vuln = raw_key.rsplit(":", 1)
            if vuln == "generic" and bucket in specific_by_bucket:
                group_key = specific_by_bucket[bucket]
        groups.setdefault(group_key, []).append(entry)

    merged: list[dict[str, Any]] = []
    for group_key, members in groups.items():
        ranked = sorted(
            members,
            key=lambda e: (
                _TIER_PRIORITY.get(str(e.get("evidence_tier") or ""), 0),
                float(e.get("calibrated_confidence") or 0.0),
                len(e.get("receipt_ids") or ()),
                1 if str(e.get("node_id") or "").startswith("sink:") else 0,
            ),
            reverse=True,
        )
        winner = dict(ranked[0])
        all_receipts = _merge_unique_strings(
            [rid for m in members for rid in (m.get("receipt_ids") or ())]
        )
        all_node_ids = _merge_unique_strings([str(m.get("node_id") or "") for m in members])
        winner["canonical_key"] = group_key
        winner["receipt_ids"] = all_receipts
        winner["receipt_count"] = len(all_receipts)
        winner["merged_node_ids"] = all_node_ids
        winner["duplicate_count"] = max(0, len(all_node_ids) - 1)
        merged.append(winner)

    merged.sort(
        key=lambda e: (
            _TIER_PRIORITY.get(str(e.get("evidence_tier") or ""), 0),
            float(e.get("calibrated_confidence") or 0.0),
            int(e.get("receipt_count") or 0),
        ),
        reverse=True,
    )
    return merged


__all__ = [
    "EvidenceTier",
    "canonical_finding_key",
    "canonical_finding_key_from_parts",
    "canonical_location_bucket",
    "deduplicate_agent_findings",
    "evaluate_finding_confidence",
    "is_bootstrap_or_operator_env_path",
    "is_refuted_finding_node",
    "is_refuted_text",
    "normalize_finding_path",
    "normalize_finding_vuln_type",
]
