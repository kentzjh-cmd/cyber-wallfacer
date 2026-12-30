"""Deterministic ImpactRouter for minimal-subgraph incremental scanning."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from wallfacer.deduction.code_audit import resolve_workspace_code_roots
from wallfacer.deduction.cve_verifier import deduce_cve_chains, package_import_patterns
from wallfacer.graph import GraphStore, SecurityGraph, load_graph_snapshot
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    RelationType,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.workspace.chain_codec import load_run_chains
from wallfacer.workspace.manifest import (
    RUN_GRAPH_SNAPSHOT_NAME,
    AssetManifest,
    ChangeSet,
    build_asset_manifest,
    diff_manifests,
    find_latest_baseline_run,
    load_asset_manifest,
)

DEFAULT_MAX_CODE_CHANGE_RATIO = 0.40
_GLOBAL_CONFIG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|/)securityconfig[^/]*$", re.IGNORECASE),
    re.compile(r"(?:^|/)[^/]*filter[^/]*\.java$", re.IGNORECASE),
    re.compile(r"(?:^|/)nginx\.conf$", re.IGNORECASE),
    re.compile(r"(?:^|/)[^/]*clusterrole[^/]*\.ya?ml$", re.IGNORECASE),
    re.compile(r"(?:^|/)application(?:-[^/]+)?\.(?:ya?ml|properties)$", re.IGNORECASE),
    re.compile(r"(?:^|/)web\.xml$", re.IGNORECASE),
    re.compile(r"(?:^|/)shiro\.ini$", re.IGNORECASE),
)
_EXPOSURE_RULE_KINDS = frozenset({"waf", "sg"})


@dataclass(frozen=True, slots=True)
class ImpactPlan:
    """Routing decision mapping a 4-axis ``ChangeSet`` to minimal stage work."""

    mode: str  # "incremental" | "full_fallback"
    fallback_reason: str = ""
    prune_node_ids: tuple[str, ...] = ()
    run_config_recon: bool = False
    full_recon: bool = False
    recon_config_files: tuple[str, ...] = ()
    run_code_audit: bool = False
    audit_target_files: tuple[str, ...] = ()
    target_cve_node_ids: tuple[str, ...] = ()
    run_deduce: bool = False
    reverify_chain_keys: tuple[str, ...] = ()
    escalation_reasons: tuple[str, ...] = ()

    @property
    def is_noop(self) -> bool:
        return self.mode == "incremental" and not any((
            self.prune_node_ids, self.run_config_recon, self.run_code_audit,
            self.target_cve_node_ids, self.run_deduce, self.reverify_chain_keys,
        ))

    def to_dict(self) -> dict[str, Any]:
        return {f.name: (list(v) if isinstance(v, tuple) else v) for f in fields(self) for v in (getattr(self, f.name),)}


@dataclass(slots=True)
class IncrementalContext:
    """Loaded baseline state, computed ChangeSet, and ImpactPlan for a run."""

    base_run_id: str | None
    prev_manifest: AssetManifest | None
    curr_manifest: AssetManifest
    change_set: ChangeSet | None
    plan: ImpactPlan
    pruned_count: int = 0
    base_run_dir: Path | None = None
    skipped_summary: dict[str, int] = field(default_factory=dict)
    preserved_cve_chains: tuple[AttackChain, ...] = ()
    preserved_stage3_chains: tuple[AttackChain, ...] = ()


def is_global_config_path(rel_path: str) -> bool:
    """Return ``True`` when a config path has global cross-route security impact."""
    norm = rel_path.replace("\\", "/").removeprefix("./")
    return any(p.search(norm) for p in _GLOBAL_CONFIG_PATTERNS)


def _surviving_node_ids(curr: AssetManifest | None) -> set[str]:
    if curr is None:
        return set()
    kept = {nid for e in (*curr.code.values(), *curr.config.values()) for nid in e.node_ids}
    kept.update(nid for r in curr.rules.values() for nid in r.node_ids)
    kept.update(v.node_id for v in curr.vulnerabilities.values() if v.node_id)
    return kept


def _collect_prune_ids(change_set: ChangeSet, prev: AssetManifest, curr: AssetManifest | None) -> tuple[str, ...]:
    surviving = _surviving_node_ids(curr)
    removed: set[str] = set()
    for p in change_set.code.removed:
        if p in prev.code:
            removed.update(prev.code[p].node_ids)
    for p in change_set.config.removed:
        if p in prev.config:
            removed.update(prev.config[p].node_ids)
    for rid in change_set.rules.removed:
        if rid in prev.rules:
            removed.update(prev.rules[rid].node_ids)
    for vkey in change_set.vulnerabilities.removed:
        if vkey in prev.vulnerabilities and prev.vulnerabilities[vkey].node_id:
            removed.add(prev.vulnerabilities[vkey].node_id)
    return tuple(sorted(nid for nid in removed if nid and nid not in surviving))


def _expand_code_neighbors(
    store: GraphStore, project_id: str, seed_files: Sequence[str], prev_manifest: AssetManifest, hops: int = 2,
) -> tuple[str, ...]:
    """Expand changed code files 1-2 hops along CALLS / EXPOSES edges."""
    target_files: set[str] = set(seed_files)
    seed_nodes: set[str] = set()
    for path in seed_files:
        entry = prev_manifest.code.get(path)
        if entry is not None:
            seed_nodes.update(entry.node_ids)
    if not seed_nodes:
        return tuple(sorted(target_files))

    frontier = set(seed_nodes)
    visited = set(seed_nodes)
    valid_rels = {RelationType.CALLS.value, RelationType.EXPOSES.value}
    for _ in range(max(0, hops)):
        next_frontier: set[str] = set()
        for nid in frontier:
            for edge in (*store.outgoing(nid, project_id=project_id), *store.incoming(nid, project_id=project_id)):
                rel = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
                if rel not in valid_rels:
                    continue
                other = edge.target_id if edge.source_id == nid else edge.source_id
                if other in visited:
                    continue
                visited.add(other)
                next_frontier.add(other)
                node = store.get_node(other, project_id=project_id)
                if node is not None:
                    f = str(node.attributes.get("file") or "").strip()
                    if f:
                        target_files.add(f.replace("\\", "/").removeprefix("./"))
        frontier = next_frontier
        if not frontier:
            break
    return tuple(sorted(target_files))


def _system_cve_ids(manifest: AssetManifest) -> set[str]:
    return {v.node_id for v in manifest.vulnerabilities.values() if v.category == "system" and v.node_id}


def _resolve_source_file(rel: str, code_roots: Sequence[Path]) -> Path | None:
    rel_p = Path(rel)
    for root in code_roots:
        base = root.resolve()
        cands = [rel_p if rel_p.is_absolute() else base / rel_p]
        if len(rel_p.parts) > 1 and not rel_p.is_absolute():
            cands.append(base / Path(*rel_p.parts[1:]) if rel_p.parts[0] == base.name else base / rel_p.parts[-1])
            cands.extend(anc / rel_p for anc in base.parents[:2])
        for cand in cands:
            try:
                resolved = cand.resolve()
            except OSError:
                continue
            if resolved.is_relative_to(base) and resolved.is_file():
                return resolved
    return None


def _find_resurrected_dep_cves(
    changed_files: Sequence[str],
    prev_manifest: AssetManifest,
    code_roots: Sequence[Path],
    file_texts: Mapping[str, str] | None = None,
) -> set[str]:
    """Scan changed code files for imports of previously unreachable dependency CVEs."""
    candidates = [
        v for v in prev_manifest.vulnerabilities.values()
        if v.category == "dependency" and v.package_name and v.node_id and v.last_verdict in ("unreachable", "")
    ]
    if not candidates or not changed_files:
        return set()
    texts: list[str] = []
    for rel in changed_files:
        if file_texts is not None and rel in file_texts:
            texts.append(file_texts[rel])
        elif (fpath := _resolve_source_file(rel, code_roots)) is not None:
            try:
                texts.append(fpath.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                continue
    combined = "\n".join(texts) if texts else ""
    if not combined:
        return set()
    return {v.node_id for v in candidates if any(p.search(combined) for p in package_import_patterns(v.package_name))}


def _chain_keys_for_rules(
    prev_chains: Sequence[AttackChain], rule_node_ids: set[str], *, broad_waf_or_sg: bool,
) -> tuple[str, ...]:
    keys: set[str] = set()
    for chain in prev_chains:
        if broad_waf_or_sg:
            keys.add(chain.chain_id)
            continue
        if any(nid in rule_node_ids for nid in chain.path_node_ids) or any(
            g.node_id in rule_node_ids for g in chain.gates if g.node_id
        ):
            keys.add(chain.chain_id)
    return tuple(sorted(keys))


def compute_impact_plan(
    change_set: ChangeSet | None,
    prev_graph: GraphStore | None,
    prev_manifest: AssetManifest | None,
    curr_manifest: AssetManifest | None = None,
    *,
    project_id: str = "default",
    max_code_change_ratio: float = DEFAULT_MAX_CODE_CHANGE_RATIO,
    prev_chains: Sequence[AttackChain] = (),
    code_roots: Sequence[Path] = (),
    file_texts: Mapping[str, str] | None = None,
) -> ImpactPlan:
    """Deterministically map a 4-axis ``ChangeSet`` to a minimal ``ImpactPlan``."""
    if prev_manifest is None or prev_graph is None or change_set is None:
        return ImpactPlan(
            mode="full_fallback",
            fallback_reason="missing_or_invalid_baseline",
            run_config_recon=True,
            full_recon=True,
            run_code_audit=True,
            run_deduce=True,
        )

    total_code = max(1, len(prev_manifest.code) or len(curr_manifest.code if curr_manifest else ()))
    changed_code_count = len(change_set.code.added) + len(change_set.code.modified)
    ratio = changed_code_count / total_code
    if changed_code_count > 0 and ratio > max_code_change_ratio:
        return ImpactPlan(
            mode="full_fallback",
            fallback_reason=f"code_change_ratio={ratio:.2f}>{max_code_change_ratio:.2f}",
            run_config_recon=True, full_recon=True, run_code_audit=True, run_deduce=True,
        )

    if change_set.is_empty:
        return ImpactPlan(mode="incremental")

    prune_ids = _collect_prune_ids(change_set, prev_manifest, curr_manifest)
    run_recon = False
    full_recon = False
    recon_files: set[str] = set()
    run_audit = False
    audit_files: set[str] = set()
    target_cves: set[str] = set()
    reverify_chains: set[str] = set()
    escalations: list[str] = []
    run_deduce = False

    # 1. Rules axis: 0 LLM code_audit & 0 config_recon
    if not change_set.rules.is_empty:
        run_deduce = True
        changed_rules = set(change_set.rules.added) | set(change_set.rules.modified) | set(change_set.rules.removed)
        rule_kinds = {
            (curr_manifest.rules[r].rule_kind if curr_manifest and r in curr_manifest.rules else prev_manifest.rules[r].rule_kind)
            for r in changed_rules
            if (curr_manifest and r in curr_manifest.rules) or r in prev_manifest.rules
        }
        broad_exposure = bool(rule_kinds & _EXPOSURE_RULE_KINDS)
        chains_src = prev_chains or prev_graph.list_chains(project_id=project_id)
        reverify_chains.update(_chain_keys_for_rules(chains_src, changed_rules, broad_waf_or_sg=broad_exposure))
        if broad_exposure:
            target_cves.update(_system_cve_ids(curr_manifest or prev_manifest))

    # 2. Config axis: global patterns escalate to full_recon
    if not change_set.config.is_empty:
        run_recon = True
        run_deduce = True
        changed_cfgs = sorted(set(change_set.config.added) | set(change_set.config.modified) | set(change_set.config.removed))
        for cfg in changed_cfgs:
            if is_global_config_path(cfg):
                full_recon = True
                escalations.append(f"global_config:{cfg}")
        recon_files.update(set(change_set.config.added) | set(change_set.config.modified))
        target_cves.update(_system_cve_ids(curr_manifest or prev_manifest))

    # 3. Code axis: 1-2 hop CALLS/EXPOSES neighbor expansion + reverse CVE resurrection check
    if not change_set.code.is_empty:
        run_deduce = True
        changed_code = sorted(set(change_set.code.added) | set(change_set.code.modified))
        if changed_code:
            run_audit = True
            audit_files.update(_expand_code_neighbors(prev_graph, project_id, changed_code, prev_manifest, hops=2))
            target_cves.update(_find_resurrected_dep_cves(changed_code, prev_manifest, code_roots, file_texts=file_texts))

    # 4. Vulnerabilities axis: verify only added + upgraded CVEs
    if not change_set.vulnerabilities.is_empty:
        run_deduce = True
        src_manifest = curr_manifest or prev_manifest
        for vkey in (*change_set.vulnerabilities.added, *change_set.upgraded_vulns):
            ventry = src_manifest.vulnerabilities.get(vkey)
            if ventry is not None and ventry.node_id:
                target_cves.add(ventry.node_id)

    return ImpactPlan(
        mode="incremental", prune_node_ids=prune_ids, run_config_recon=run_recon, full_recon=full_recon,
        recon_config_files=tuple(sorted(recon_files)), run_code_audit=run_audit,
        audit_target_files=tuple(sorted(audit_files)), target_cve_node_ids=tuple(sorted(target_cves)),
        run_deduce=run_deduce, reverify_chain_keys=tuple(sorted(reverify_chains)), escalation_reasons=tuple(escalations),
    )


def prune_removed_assets(store: GraphStore, project_id: str, prune_node_ids: Iterable[str]) -> int:
    """Remove nodes owned exclusively by deleted assets along with incident edges."""
    delete_fn = getattr(store, "delete_node", None)
    if not callable(delete_fn):
        return 0
    return sum(1 for nid in prune_node_ids if delete_fn(nid, project_id=project_id))


def _affected_node_ids(
    change_set: ChangeSet, prev_manifest: AssetManifest, curr_manifest: AssetManifest | None, plan: ImpactPlan,
) -> set[str]:
    affected: set[str] = set(plan.prune_node_ids)
    code_paths = set(change_set.code.added) | set(change_set.code.modified) | set(change_set.code.removed) | set(plan.audit_target_files)
    cfg_paths = set(change_set.config.added) | set(change_set.config.modified) | set(change_set.config.removed) | set(plan.recon_config_files)
    rule_ids = set(change_set.rules.added) | set(change_set.rules.modified) | set(change_set.rules.removed)
    affected.update(rule_ids)
    for manifest in ((prev_manifest,) if curr_manifest is None else (prev_manifest, curr_manifest)):
        for p in code_paths:
            if (e := manifest.code.get(p)) is not None:
                affected.update(e.node_ids)
        for p in cfg_paths:
            if (e := manifest.config.get(p)) is not None:
                affected.update(e.node_ids)
        for rid in rule_ids:
            if (re_ := manifest.rules.get(rid)) is not None:
                affected.update(re_.node_ids)
    return affected


def _load_preserved_chains(
    base_dir: Path, project_id: str, store: GraphStore, excluded_cves: set[str], affected_node_ids: set[str], *, full_recon: bool,
) -> tuple[tuple[AttackChain, ...], tuple[AttackChain, ...]]:
    preserved_cve: list[AttackChain] = []
    preserved_s3: list[AttackChain] = []
    for chain in load_run_chains(base_dir, default_project_id=project_id):
        if chain.chain_id.endswith(":cve"):
            if chain.target_node_id not in excluded_cves and store.get_node(chain.target_node_id, project_id=project_id) is not None:
                preserved_cve.append(chain)
        elif (
            not full_recon
            and chain.status not in (ChainStatus.MITIGATED, ChainStatus.CLOSED)
            and store.get_node(chain.target_node_id, project_id=project_id) is not None
        ):
            refs = {chain.target_node_id, chain.anchor_node_id, *chain.path_node_ids, *(g.node_id for g in chain.gates if g.node_id)}
            if not (refs & affected_node_ids):
                preserved_s3.append(chain)
    return tuple(preserved_cve), tuple(preserved_s3)


def merge_preserved_chains(
    store: GraphStore, chains: list[AttackChain], inc_ctx: IncrementalContext, *, include_cves: bool = True,
) -> None:
    """Restore unaffected baseline CVE and Stage-3 chains after incremental deduce."""
    by_id = {c.chain_id: idx for idx, c in enumerate(chains)}
    for cc in (inc_ctx.preserved_cve_chains if include_cves else ()):
        if cc.chain_id not in by_id:
            store.save_chain(cc)
            by_id[cc.chain_id] = len(chains)
            chains.append(cc)
    for sc in inc_ctx.preserved_stage3_chains:
        idx = by_id.get(sc.chain_id)
        if idx is None:
            store.save_chain(sc)
            by_id[sc.chain_id] = len(chains)
            chains.append(sc)
        elif chains[idx].status in (ChainStatus.MITIGATED, ChainStatus.CLOSED) and chains[idx].verification_level == VerificationLevel.STATIC_ANALYSIS:
            chains[idx] = sc
            store.save_chain(sc)


def prepare_incremental_context(
    ws: WorkspaceConfig, store: GraphStore, *,
    runs_dir: str | Path | None = None, base_run_id: str | None = None,
    exclude_run_id: str | None = None, max_code_change_ratio: float = DEFAULT_MAX_CODE_CHANGE_RATIO,
) -> IncrementalContext:
    """Load baseline manifest + graph, diff 4 axes, compute ImpactPlan, and prune removed nodes."""
    curr_manifest = build_asset_manifest(ws, store, run_id="")
    resolved_base = base_run_id or find_latest_baseline_run(
        ws.root_dir, ws.project_id, runs_dir=runs_dir, exclude_run_id=exclude_run_id,
    )
    if not resolved_base:
        plan = compute_impact_plan(None, None, None, curr_manifest, project_id=ws.project_id)
        return IncrementalContext(None, None, curr_manifest, None, plan)

    base_root = Path(runs_dir) if runs_dir is not None else Path(ws.root_dir) / "runs"
    base_dir = base_root / resolved_base
    prev_manifest = load_asset_manifest(base_dir)
    snap_path = base_dir / RUN_GRAPH_SNAPSHOT_NAME
    if prev_manifest is None or not snap_path.is_file():
        plan = compute_impact_plan(None, None, None, curr_manifest, project_id=ws.project_id)
        return IncrementalContext(resolved_base, None, curr_manifest, None, plan, base_run_dir=base_dir)

    prev_graph = SecurityGraph()
    try:
        load_graph_snapshot(snap_path, store=prev_graph, project_id=ws.project_id)
    except (OSError, ValueError, KeyError):
        plan = compute_impact_plan(None, None, None, curr_manifest, project_id=ws.project_id)
        return IncrementalContext(resolved_base, None, curr_manifest, None, plan, base_run_dir=base_dir)

    change_set = diff_manifests(prev_manifest, curr_manifest)
    code_roots = [Path(ws.root_dir), *[Path(r) if Path(r).is_absolute() else (Path(ws.root_dir) / r) for r in ws.repo_paths]]
    plan = compute_impact_plan(
        change_set, prev_graph, prev_manifest, curr_manifest,
        project_id=ws.project_id, max_code_change_ratio=max_code_change_ratio, code_roots=code_roots,
    )
    pruned = 0
    preserved_cve_chains: tuple[AttackChain, ...] = ()
    preserved_stage3_chains: tuple[AttackChain, ...] = ()
    if plan.mode == "incremental" and isinstance(store, SecurityGraph):
        load_graph_snapshot(snap_path, store=store, project_id=ws.project_id, agent_overlay_only=not plan.is_noop)
        pruned = prune_removed_assets(store, ws.project_id, plan.prune_node_ids)
        excluded_cves = set(plan.target_cve_node_ids) | set(plan.prune_node_ids)
        affected_nodes = _affected_node_ids(change_set, prev_manifest, curr_manifest, plan)
        preserved_cve_chains, preserved_stage3_chains = _load_preserved_chains(
            base_dir, ws.project_id, store, excluded_cves, affected_nodes, full_recon=plan.full_recon,
        )
    skipped = {
        "config_recon_skipped": int(plan.mode == "incremental" and not plan.run_config_recon),
        "code_audit_skipped": int(plan.mode == "incremental" and not plan.run_code_audit),
        "deduce_skipped": int(plan.mode == "incremental" and not plan.run_deduce),
        "pruned_nodes": pruned,
    }
    return IncrementalContext(
        resolved_base, prev_manifest, curr_manifest, change_set, plan, pruned,
        base_dir, skipped, preserved_cve_chains, preserved_stage3_chains,
    )


def execute_incremental_deduce(
    service: Any, ws: WorkspaceConfig, store: GraphStore, *, inc_ctx: IncrementalContext | None,
    target_node_id: str | None = None, assume_breach_node_id: str | None = None,
    include_crown_jewels: bool = False, include_cves: bool = False, min_cve_severity: str = "HIGH",
) -> list[AttackChain]:
    """Single source of truth for CLI/MCP incremental deduce, targeted CVE, and preservation."""
    inc_mode = inc_ctx is not None and inc_ctx.plan.mode == "incremental"
    if not inc_mode or inc_ctx is None:
        return list(service.deduce(
            ws, store, target_node_id=target_node_id, assume_breach_node_id=assume_breach_node_id,
            include_crown_jewels=include_crown_jewels, include_cves=include_cves, min_cve_severity=min_cve_severity,
        ))
    if not inc_ctx.plan.run_deduce:
        return list(store.list_chains(project_id=ws.project_id))
    chains = list(service.deduce(
        ws, store, target_node_id=target_node_id, assume_breach_node_id=assume_breach_node_id,
        include_crown_jewels=include_crown_jewels, include_cves=False, min_cve_severity=min_cve_severity,
    ))
    if include_cves and inc_ctx.plan.target_cve_node_ids:
        cve_chains = deduce_cve_chains(
            store, project_id=ws.project_id, code_roots=resolve_workspace_code_roots(ws),
            min_severity=min_cve_severity, target_cve_node_ids=inc_ctx.plan.target_cve_node_ids,
        )
        known_cids = {c.chain_id for c in chains}
        for cc in cve_chains:
            store.save_chain(cc)
            if cc.chain_id not in known_cids:
                chains.append(cc)
    merge_preserved_chains(store, chains, inc_ctx, include_cves=include_cves)
    return chains


__all__ = [
    "DEFAULT_MAX_CODE_CHANGE_RATIO", "ImpactPlan", "IncrementalContext", "compute_impact_plan",
    "execute_incremental_deduce", "is_global_config_path", "merge_preserved_chains",
    "prepare_incremental_context", "prune_removed_assets",
]
