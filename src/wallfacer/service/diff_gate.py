"""Diff-aware PR gate with baseline suppression (N2-2, PRD §5, ARCH §8).

The gate consumes the deduced ``AttackChain`` list and answers one question:
*does this change introduce a new reachable risk?* Only
**newly introduced reachable** risks fail the gate:

* a ``no_route`` chain (reachability = ``no_route``) never fails the gate;
* a finding whose key is present in the baseline is suppressed;
* when a diff path list is supplied, a finding counts as ``new`` only when it
  is not baselined **and** touches a changed file (or has no file-derived
  location, in which case its identity is the chain key);
* mitigated/closed chains never fail the gate.

Findings are keyed by a stable fingerprint derived from the chain identity
(``chain_id``) so the same chain produces the same key across runs. A baseline
file is a small JSON document mapping those keys to a short reason.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from wallfacer.models import AttackChain, ChainStatus, Reachability

GATE_SCHEMA_VERSION = "wallfacer.pr_gate.v1"
BASELINE_SCHEMA_VERSION = "wallfacer.pr_gate_baseline.v1"

_FILE_LOC_RE = re.compile(r"^(?P<path>[^:\s]+):(?P<line>\d+)(?:-\d+)?$")
_NON_FILE_PREFIXES = (
    "waf:",
    "coraza:",
    "edr:",
    "chain:",
    "live-target-probe:",
    "task:",
    "sandbox-overlay:",
    "rule:",
    "twin:",
    "compose:",
    "lab:",
    "project:",
    "anchor:",
)


@dataclass(frozen=True, slots=True)
class GateFinding:
    """One gated finding with the reason it was kept or suppressed."""

    key: str
    chain_id: str
    status: str
    reachability: str
    exploitability: str | None
    impact_level: str
    touched_files: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "chain_id": self.chain_id,
            "status": self.status,
            "reachability": self.reachability,
            "exploitability": self.exploitability,
            "impact_level": self.impact_level,
            "touched_files": list(self.touched_files),
            "reasons": list(self.reasons),
        }


@dataclass(slots=True)
class GateReport:
    """Result of evaluating a diff-aware PR gate."""

    project_id: str
    passed: bool
    new_findings: list[GateFinding] = field(default_factory=list)
    baselined_findings: list[GateFinding] = field(default_factory=list)
    excluded_findings: list[GateFinding] = field(default_factory=list)
    changed_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": GATE_SCHEMA_VERSION,
            "project_id": self.project_id,
            "passed": self.passed,
            "changed_paths": list(self.changed_paths),
            "summary": {
                "total_chains": (
                    len(self.new_findings)
                    + len(self.baselined_findings)
                    + len(self.excluded_findings)
                ),
                "new_failures": len(self.new_findings),
                "baselined": len(self.baselined_findings),
                "excluded": len(self.excluded_findings),
            },
            "new_findings": [f.to_dict() for f in self.new_findings],
            "baselined_findings": [f.to_dict() for f in self.baselined_findings],
            "excluded_findings": [f.to_dict() for f in self.excluded_findings],
        }


def finding_key(chain: AttackChain) -> str:
    """Return the stable finding key for ``chain`` (deterministic across runs)."""
    return chain.chain_id


def chain_touched_files(chain: AttackChain) -> tuple[str, ...]:
    """Return the file paths a chain touches, derived from gate evidence locations."""
    paths: list[str] = []
    for gate in chain.ordered_gates():
        for ev in gate.evidences:
            loc = (ev.location or "").strip()
            if not loc or loc.startswith(_NON_FILE_PREFIXES) or "://" in loc:
                continue
            m = _FILE_LOC_RE.match(loc)
            if m and ("/" in m.group("path") or "." in m.group("path")):
                candidate = m.group("path").lstrip("/")
                if candidate not in paths:
                    paths.append(candidate)
    return tuple(paths)


def _norm_rel_path(raw: str) -> str:
    norm = raw.replace("\\", "/").strip().lstrip("/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _paths_intersect(touched: Sequence[str], changed: Sequence[str]) -> bool:
    changed_set = {_norm_rel_path(c) for c in changed if c and c.strip()}
    if not changed_set:
        return False
    for path in touched:
        norm = _norm_rel_path(path)
        if norm in changed_set:
            return True
        if any(norm.endswith("/" + c) or c.endswith("/" + norm) for c in changed_set):
            return True
    return False


def build_baseline(chains: Iterable[AttackChain], *, reason: str = "pre-existing") -> dict[str, Any]:
    """Build a baseline document from active, reachable chains (excluding mitigated/closed/no_route)."""
    keys: list[str] = []
    for chain in chains:
        if chain.reachability == Reachability.NO_ROUTE:
            continue
        if chain.status in (ChainStatus.MITIGATED, ChainStatus.CLOSED):
            continue
        key = finding_key(chain)
        if key not in keys:
            keys.append(key)
    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "reason": reason,
        "keys": sorted(keys),
    }


def evaluate_pr_gate(
    chains: Sequence[AttackChain],
    *,
    baseline_keys: Iterable[str] | Mapping[str, Any] | None = None,
    changed_paths: Sequence[str] | None = None,
    project_id: str = "",
) -> GateReport:
    """Evaluate the diff-aware PR gate for ``chains``.

    Only newly introduced reachable risks (not baselined, not ``no_route``, not
    mitigated/closed, and touching changed files when a diff is supplied) fail
    the gate.
    """
    if isinstance(baseline_keys, Mapping):
        raw_keys = baseline_keys.get("keys") or baseline_keys.get("baseline") or ()
    else:
        raw_keys = baseline_keys or ()
    suppressed = {str(k) for k in raw_keys}
    changed = tuple(str(p) for p in (changed_paths or ()))
    has_diff = bool(changed)

    report = GateReport(
        project_id=project_id,
        passed=True,
        changed_paths=changed,
    )
    for chain in chains:
        key = finding_key(chain)
        touched = chain_touched_files(chain)
        finding = GateFinding(
            key=key,
            chain_id=chain.chain_id,
            status=chain.status.value,
            reachability=chain.reachability.value,
            exploitability=(
                chain.exploitability.value if chain.exploitability is not None else None
            ),
            impact_level=chain.impact_level.value,
            touched_files=touched,
        )
        if chain.reachability == Reachability.NO_ROUTE:
            report.excluded_findings.append(
                replace(finding, reasons=("no_route",))
            )
            continue
        if chain.status in (ChainStatus.MITIGATED, ChainStatus.CLOSED):
            report.excluded_findings.append(
                replace(finding, reasons=("not_exploitable",))
            )
            continue
        if key in suppressed:
            report.baselined_findings.append(
                replace(finding, reasons=("baselined",))
            )
            continue
        if has_diff and touched and not _paths_intersect(touched, changed):
            report.excluded_findings.append(
                replace(finding, reasons=("outside_diff",))
            )
            continue
        report.new_findings.append(finding)

    report.passed = len(report.new_findings) == 0
    return report


__all__ = [
    "BASELINE_SCHEMA_VERSION",
    "GATE_SCHEMA_VERSION",
    "GateFinding",
    "GateReport",
    "build_baseline",
    "chain_touched_files",
    "evaluate_pr_gate",
    "finding_key",
]
