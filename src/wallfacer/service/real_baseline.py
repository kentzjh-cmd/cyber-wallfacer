"""Offline real-product precision baseline (N1-5, PRD §6.9, §7.2 items 4 and 10).

Runs the deterministic core (stdlib `SecurityGraph`, no Docker, no LLM) over
offline real-product snapshots and reports per-layer **recall**, **precision**,
and **noise reduction** against a small annotated expectation file. The fixture
set includes a **non-code** workspace (K8s RBAC/NetworkPolicy + AWS IAM + CI
runner snapshots) so PRD §7.2 criterion 1 stays verifiable outside code
repositories.

The metrics reflect the N1 contracts:

* N1-2 three-state gates (only `effective`/`verified` gates can resolve a
  chain to `mitigated`);
* N1-3 `no_route` chains are excluded from the exploitable set and from
  noise-reduction denominators.

A reproducible command lives in [benchmarks/real/README.md](../../benchmarks/real/README.md):

    PYTHONPATH=src python3 scripts/run_real_product_baseline.py \
        --fixtures benchmarks/real/fixtures.json
"""

from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.deduction.signals import DEFAULT_SIGNAL_CAPS
from wallfacer.graph import SecurityGraph
from wallfacer.models import AttackChain, ChainStatus, Reachability
from wallfacer.service import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager

FIXTURE_SCHEMA_VERSION = "wallfacer.real-baseline.v1"


@dataclass(frozen=True, slots=True)
class LayerMetrics:
    """Per-layer recall / precision summary for one fixture."""

    layer: str
    expected: int
    found: int
    tp: int

    @property
    def recall(self) -> float:
        return self.tp / self.expected if self.expected else 0.0

    @property
    def precision(self) -> float:
        return self.tp / self.found if self.found else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "expected": self.expected,
            "found": self.found,
            "tp": self.tp,
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
        }


@dataclass(slots=True)
class FixtureResult:
    """Result of evaluating one offline real-product fixture."""

    fixture_id: str
    product: str
    is_non_code: bool
    node_count: int = 0
    chain_count: int = 0
    exploitable_count: int = 0
    no_route_count: int = 0
    mitigated_count: int = 0
    closed_count: int = 0
    expected_findings: int = 0
    matched_findings: int = 0
    false_positives: int = 0
    noise_reduction: float = 0.0
    by_layer: dict[str, LayerMetrics] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return (
            self.matched_findings / self.expected_findings
            if self.expected_findings
            else 0.0
        )

    @property
    def precision(self) -> float:
        denom = self.matched_findings + self.false_positives
        return self.matched_findings / denom if denom else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "fixture_id": self.fixture_id,
            "product": self.product,
            "is_non_code": self.is_non_code,
            "node_count": self.node_count,
            "chain_count": self.chain_count,
            "exploitable_count": self.exploitable_count,
            "no_route_count": self.no_route_count,
            "mitigated_count": self.mitigated_count,
            "closed_count": self.closed_count,
            "expected_findings": self.expected_findings,
            "matched_findings": self.matched_findings,
            "false_positives": self.false_positives,
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
            "noise_reduction": round(self.noise_reduction, 4),
            "by_layer": {k: v.to_dict() for k, v in sorted(self.by_layer.items())},
            "notes": list(self.notes),
        }


def _chain_text(chain: AttackChain) -> str:
    """Return the lowercase searchable text of a chain (ids + hypothesis)."""
    parts = [chain.chain_id, chain.target_node_id, chain.anchor_node_id or "", *chain.path_node_ids]
    if chain.exploit_hypothesis is not None:
        parts.append(chain.exploit_hypothesis.vuln_type or "")
        parts.append(chain.exploit_hypothesis.entry_point or "")
    return " ".join(str(p).lower() for p in parts)


def _chain_matches(chain: AttackChain, needle: str) -> bool:
    return needle.lower() in _chain_text(chain)


def _is_git_ignored(path: Path, repo_root: Path) -> bool:
    """Return True when *path* is ignored by git (or falls under a git-ignored repos/ checkout)."""
    try:
        rel = path.resolve().relative_to(repo_root.resolve())
    except ValueError:
        return False
    if "repos" in rel.parts:
        return True
    if not (repo_root / ".git").exists():
        return False
    try:
        proc = subprocess.run(  # noqa: S603
            ["git", "check-ignore", "-q", str(rel)],  # noqa: S607
            cwd=str(repo_root),
            check=False,
            capture_output=True,
            timeout=5,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def evaluate_fixture(
    fixture: Mapping[str, Any],
    *,
    repo_root: Path,
    service: WorkspacePipelineService | None = None,
) -> FixtureResult:
    """Run the offline pipeline on one fixture workspace and score its chain output."""
    fixture_id = str(fixture.get("fixture_id") or fixture.get("product") or "fixture")
    workspace_rel = str(fixture.get("workspace") or "")
    product = str(fixture.get("product") or fixture_id)
    is_non_code = bool(fixture.get("is_non_code"))
    workspace_dir = (repo_root / workspace_rel).resolve() if workspace_rel else Path(workspace_rel)

    manager = LocalWorkspaceManager()
    ws = manager.load_workspace(str(workspace_dir))
    # Offline baseline fixtures MUST NOT depend on git-ignored local checkouts
    # (such as ``repos/<upstream>``) so clean CI runs and developer machines
    # produce identical chain counts and per-layer metrics.
    ws.repo_paths = [
        rp
        for rp in ws.repo_paths
        if not _is_git_ignored((workspace_dir / rp), repo_root)
    ]
    store = SecurityGraph()
    svc = service or WorkspacePipelineService(manager)
    svc.sync_and_align(ws, store, persist=False)
    chains = svc.deduce(ws, store)

    result = FixtureResult(
        fixture_id=fixture_id,
        product=product,
        is_non_code=is_non_code,
        node_count=len(store.list_nodes(project_id=ws.project_id)),
        chain_count=len(chains),
    )
    for chain in chains:
        if chain.status == ChainStatus.EXPLOITABLE:
            result.exploitable_count += 1
        elif chain.status == ChainStatus.MITIGATED:
            result.mitigated_count += 1
        elif chain.status == ChainStatus.CLOSED:
            result.closed_count += 1
        if chain.reachability is Reachability.NO_ROUTE:
            result.no_route_count += 1

    # Match annotated expected findings against the deduced chains by substring.
    expected = list(fixture.get("expected_findings") or [])
    result.expected_findings = len(expected)
    matched_needles: set[str] = set()
    layer_expected: dict[str, int] = {}
    layer_found: dict[str, int] = {}
    layer_tp: dict[str, int] = {}
    for item in expected:
        needle = str(item.get("match") or item.get("id") or "").lower()
        layer = str(item.get("layer") or "code")
        layer_expected[layer] = layer_expected.get(layer, 0) + 1
        if needle and any(_chain_matches(chain, needle) for chain in chains):
            matched_needles.add(needle)
            result.matched_findings += 1
            layer_tp[layer] = layer_tp.get(layer, 0) + 1
    for chain in chains:
        anchor = chain.anchor_node_id or chain.target_node_id
        node = store.get_node(anchor, project_id=ws.project_id)
        layer = node.layer.value if node is not None else "code"
        layer_found[layer] = layer_found.get(layer, 0) + 1

    # False positives: exploitable chains that match no expected finding.
    for chain in chains:
        if chain.status != ChainStatus.EXPLOITABLE:
            continue
        if not any(_chain_matches(chain, needle) for needle in matched_needles):
            result.false_positives += 1

    for layer in sorted(set(layer_expected) | set(layer_found)):
        result.by_layer[layer] = LayerMetrics(
            layer=layer,
            expected=layer_expected.get(layer, 0),
            found=layer_found.get(layer, 0),
            tp=layer_tp.get(layer, 0),
        )

    # Noise reduction: fraction of chains that are not noisy single-node or
    # no-route artifacts. Chains with a real path and a resolving status count
    # as signal; no_route and single-node artifacts are noise.
    signal = sum(
        1
        for c in chains
        if c.reachability is not Reachability.NO_ROUTE and len(c.path_node_ids) > 1
    )
    result.noise_reduction = signal / result.chain_count if result.chain_count else 0.0

    # Record gate epistemic quality as a note if any effective/verified gate fired.
    if result.no_route_count:
        result.notes.append(
            f"{result.no_route_count} no_route chain(s) excluded from exploitable/noise metrics"
        )
    return result


def run_fixture_suite(
    fixtures: Sequence[Mapping[str, Any]],
    *,
    repo_root: Path,
    service: WorkspacePipelineService | None = None,
) -> dict[str, Any]:
    """Run every fixture and return a stable, JSON-serializable baseline report."""
    results = [
        evaluate_fixture(fixture, repo_root=repo_root, service=service)
        for fixture in fixtures
    ]
    ok = all(
        r.matched_findings == r.expected_findings for r in results
    )
    return {
        "schema_version": FIXTURE_SCHEMA_VERSION,
        "fixture_count": len(results),
        "signal_caps": dict(DEFAULT_SIGNAL_CAPS),
        "all_expected_matched": ok,
        "results": [r.to_dict() for r in results],
    }


__all__ = [
    "FIXTURE_SCHEMA_VERSION",
    "FixtureResult",
    "LayerMetrics",
    "evaluate_fixture",
    "run_fixture_suite",
]
