"""Risk-Delta cross-run comparison engine for incremental scans and PR gates."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.graph import SecurityGraph, load_graph_snapshot, save_graph_snapshot
from wallfacer.guardrails.finding_confidence import (
    _TIER_PRIORITY,
    canonical_finding_key,
    evaluate_finding_confidence,
    is_refuted_finding_node,
)
from wallfacer.models import AttackChain, NodeType, SecurityNode
from wallfacer.service.diff_gate import chain_touched_files, finding_key
from wallfacer.workspace.manifest import (
    RUN_GRAPH_SNAPSHOT_NAME,
    ChangeSet,
    atomic_write_json,
    build_asset_manifest,
    save_asset_manifest,
)

RISK_DELTA_SCHEMA_VERSION = 1
RISK_DELTA_FILENAME = "risk_delta.json"
_INACTIVE_STATUSES = frozenset({"mitigated", "closed"})


def _is_cve_chain_dict(chain: Mapping[str, Any]) -> bool:
    cid = str(chain.get("chain_id") or "")
    target = str(chain.get("target_node_id") or "")
    return ":cve:" in cid or cid.endswith(":cve") or (target.startswith("vuln:") and not target.startswith("vuln:sink"))


def _chain_to_summary(chain: AttackChain | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(chain, Mapping):
        return {
            "chain_id": str(chain.get("chain_id") or ""),
            "key": str(chain.get("chain_id") or ""),
            "status": str(chain.get("status") or ""),
            "reachability": str(chain.get("reachability") or "unknown"),
            "exploitability": chain.get("exploitability"),
            "impact_level": str(chain.get("impact_level") or "medium"),
            "target_node_id": str(chain.get("target_node_id") or ""),
            "touched_files": list(chain.get("touched_files") or ()),
        }
    return {
        "chain_id": chain.chain_id,
        "key": finding_key(chain),
        "status": chain.status.value,
        "reachability": chain.reachability.value,
        "exploitability": chain.exploitability.value if chain.exploitability is not None else None,
        "impact_level": chain.impact_level.value,
        "target_node_id": chain.target_node_id,
        "touched_files": list(chain_touched_files(chain)),
    }


def _extract_chain_files_from_dict(chain: Mapping[str, Any]) -> tuple[str, ...]:
    if chain.get("touched_files"):
        return tuple(str(p) for p in chain["touched_files"])
    paths: list[str] = []
    for gate in chain.get("gates") or ():
        if not isinstance(gate, Mapping):
            continue
        for ev in gate.get("evidences") or ():
            if not isinstance(ev, Mapping):
                continue
            loc = str(ev.get("location") or "").strip()
            if ":" in loc and not loc.startswith(("waf:", "coraza:", "edr:", "chain:", "http", "rule:")):
                cand = loc.rsplit(":", 1)[0].lstrip("/")
                if cand and cand not in paths:
                    paths.append(cand)
    return tuple(paths)


def _paths_overlap(touched: Sequence[str], changed: set[str]) -> bool:
    if not changed:
        return False
    for raw in touched:
        norm = raw.strip().replace("\\", "/").removeprefix("./")
        if norm in changed or any(norm.endswith("/" + c) or c.endswith("/" + norm) for c in changed):
            return True
    return False


def _load_run_bundle(run_input: Path | str | Mapping[str, Any]) -> tuple[str, list[dict[str, Any]], list[SecurityNode]]:
    if isinstance(run_input, Mapping):
        rid = str(run_input.get("run_id") or "")
        raw_chains = [_chain_to_summary(c) for c in (run_input.get("chains") or ())]
        raw_nodes = list(run_input.get("nodes") or ())
        return rid, raw_chains, raw_nodes

    run_dir = Path(run_input)
    rid = run_dir.name
    chains: list[dict[str, Any]] = []
    chains_path = run_dir / "chains.json"
    if chains_path.is_file():
        try:
            doc = json.loads(chains_path.read_text(encoding="utf-8"))
            rid = str(doc.get("run_id") or rid)
            for item in doc.get("chains") or ():
                if isinstance(item, Mapping):
                    summary = _chain_to_summary(item)
                    summary["touched_files"] = list(_extract_chain_files_from_dict(item))
                    chains.append(summary)
        except (OSError, ValueError):
            pass

    nodes: list[SecurityNode] = []
    snap_path = run_dir / RUN_GRAPH_SNAPSHOT_NAME
    if snap_path.is_file():
        try:
            sg = SecurityGraph()
            load_graph_snapshot(snap_path, store=sg)
            for pid in sorted(getattr(sg, "_nodes_by_project", ())):
                nodes.extend(sg.list_nodes(project_id=pid))
        except (OSError, ValueError, KeyError):
            pass
    return rid, chains, nodes


def _index_findings(nodes: Sequence[SecurityNode]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for node in nodes:
        if node.node_type not in (NodeType.CODE_SINK, NodeType.RUNTIME_OBSERVATION):
            continue
        ckey = str(node.attributes.get("canonical_key") or canonical_finding_key(node))
        if not ckey:
            continue
        conf = evaluate_finding_confidence(node)
        tier = str(conf["evidence_tier"])
        refuted = is_refuted_finding_node(node)
        entry = {
            "canonical_key": ckey,
            "node_id": node.node_id,
            "title": node.name,
            "evidence_tier": tier,
            "calibrated_confidence": float(conf["calibrated_confidence"]),
            "refuted": refuted,
        }
        prev = indexed.get(ckey)
        if prev is None or _TIER_PRIORITY.get(tier, 0) > _TIER_PRIORITY.get(str(prev["evidence_tier"]), 0):
            indexed[ckey] = entry
    return indexed


@dataclass(frozen=True, slots=True)
class RiskDelta:
    """Structured cross-run risk drift summary."""

    base_run_id: str
    curr_run_id: str
    new_chains: tuple[dict[str, Any], ...] = ()
    revived_chains: tuple[dict[str, Any], ...] = ()
    new_findings: tuple[dict[str, Any], ...] = ()
    tier_upgraded_findings: tuple[dict[str, Any], ...] = ()
    newly_reachable_cves: tuple[dict[str, Any], ...] = ()
    resolved_items: tuple[dict[str, Any], ...] = ()
    skipped_summary: dict[str, int] = field(default_factory=dict)

    @property
    def is_empty(self) -> bool:
        return not (
            self.new_chains
            or self.revived_chains
            or self.new_findings
            or self.tier_upgraded_findings
            or self.newly_reachable_cves
            or self.resolved_items
        )

    def compact_summary(self) -> dict[str, Any]:
        return {
            "base_run_id": self.base_run_id,
            "curr_run_id": self.curr_run_id,
            "new_chains": len(self.new_chains),
            "revived_chains": len(self.revived_chains),
            "new_findings": len(self.new_findings),
            "tier_upgraded_findings": len(self.tier_upgraded_findings),
            "newly_reachable_cves": len(self.newly_reachable_cves),
            "resolved_items": len(self.resolved_items),
            "is_empty": self.is_empty,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": RISK_DELTA_SCHEMA_VERSION,
            "base_run_id": self.base_run_id,
            "curr_run_id": self.curr_run_id,
            "is_empty": self.is_empty,
            "new_chains": list(self.new_chains),
            "revived_chains": list(self.revived_chains),
            "new_findings": list(self.new_findings),
            "tier_upgraded_findings": list(self.tier_upgraded_findings),
            "newly_reachable_cves": list(self.newly_reachable_cves),
            "resolved_items": list(self.resolved_items),
            "skipped_summary": dict(self.skipped_summary),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RiskDelta:
        return cls(
            base_run_id=str(data.get("base_run_id") or ""),
            curr_run_id=str(data.get("curr_run_id") or ""),
            new_chains=tuple(dict(x) for x in (data.get("new_chains") or ()) if isinstance(x, Mapping)),
            revived_chains=tuple(dict(x) for x in (data.get("revived_chains") or ()) if isinstance(x, Mapping)),
            new_findings=tuple(dict(x) for x in (data.get("new_findings") or ()) if isinstance(x, Mapping)),
            tier_upgraded_findings=tuple(dict(x) for x in (data.get("tier_upgraded_findings") or ()) if isinstance(x, Mapping)),
            newly_reachable_cves=tuple(dict(x) for x in (data.get("newly_reachable_cves") or ()) if isinstance(x, Mapping)),
            resolved_items=tuple(dict(x) for x in (data.get("resolved_items") or ()) if isinstance(x, Mapping)),
            skipped_summary={str(k): int(v) for k, v in (data.get("skipped_summary") or {}).items()},
        )


def compute_risk_delta(
    base_run: Path | str | Mapping[str, Any],
    curr_run: Path | str | Mapping[str, Any],
    change_set: ChangeSet | None = None,
    *,
    skipped_summary: Mapping[str, int] | None = None,
) -> RiskDelta:
    """Compare two runs and classify risk drift across chains, findings, and CVEs."""
    base_id, base_chains, base_nodes = _load_run_bundle(base_run)
    curr_id, curr_chains, curr_nodes = _load_run_bundle(curr_run)

    base_by_key = {c["key"]: c for c in base_chains if c.get("key")}
    curr_by_key = {c["key"]: c for c in curr_chains if c.get("key")}

    changed_code = set(change_set.code.added) | set(change_set.code.modified) if change_set is not None else set()
    rules_or_cfg_changed = bool(change_set is not None and (not change_set.rules.is_empty or not change_set.config.is_empty))

    new_chains: list[dict[str, Any]] = []
    revived_chains: list[dict[str, Any]] = []
    newly_reachable_cves: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []

    for key in sorted(curr_by_key):
        curr_c = curr_by_key[key]
        curr_active = curr_c["status"].lower() not in _INACTIVE_STATUSES
        prev_c = base_by_key.get(key)
        prev_active = prev_c is not None and prev_c["status"].lower() not in _INACTIVE_STATUSES
        if curr_active and not prev_active:
            if _is_cve_chain_dict(curr_c):
                newly_reachable_cves.append(curr_c)
            elif (prev_c is not None) or (rules_or_cfg_changed and not _paths_overlap(curr_c.get("touched_files") or (), changed_code)):
                revived_chains.append(curr_c)
            else:
                new_chains.append(curr_c)

    for key in sorted(base_by_key):
        prev_c = base_by_key[key]
        prev_active = prev_c["status"].lower() not in _INACTIVE_STATUSES
        curr_c_opt = curr_by_key.get(key)
        curr_active = curr_c_opt is not None and curr_c_opt["status"].lower() not in _INACTIVE_STATUSES
        if prev_active and not curr_active:
            resolved.append({"kind": "cve" if _is_cve_chain_dict(prev_c) else "chain", "key": key, "previous_status": prev_c["status"]})

    base_findings = _index_findings(base_nodes)
    curr_findings = _index_findings(curr_nodes)
    new_findings: list[dict[str, Any]] = []
    tier_upgraded: list[dict[str, Any]] = []

    for ckey in sorted(curr_findings):
        cf = curr_findings[ckey]
        bf_opt = base_findings.get(ckey)
        if bf_opt is None:
            if not cf["refuted"]:
                new_findings.append(cf)
            continue
        b_rank = _TIER_PRIORITY.get(str(bf_opt["evidence_tier"]), 0)
        c_rank = _TIER_PRIORITY.get(str(cf["evidence_tier"]), 0)
        if not cf["refuted"] and c_rank > b_rank:
            tier_upgraded.append({**cf, "from_tier": bf_opt["evidence_tier"], "to_tier": cf["evidence_tier"]})

    for ckey in sorted(base_findings):
        bf = base_findings[ckey]
        cf_opt = curr_findings.get(ckey)
        if not bf["refuted"] and (cf_opt is None or cf_opt["refuted"]):
            resolved.append({"kind": "finding", "key": ckey, "node_id": bf["node_id"], "title": bf["title"]})

    return RiskDelta(
        base_run_id=base_id,
        curr_run_id=curr_id,
        new_chains=tuple(new_chains),
        revived_chains=tuple(revived_chains),
        new_findings=tuple(new_findings),
        tier_upgraded_findings=tuple(tier_upgraded),
        newly_reachable_cves=tuple(newly_reachable_cves),
        resolved_items=tuple(resolved),
        skipped_summary=dict(skipped_summary or {}),
    )


def save_risk_delta(delta: RiskDelta, run_dir: str | Path) -> Path:
    target = Path(run_dir) / RISK_DELTA_FILENAME
    atomic_write_json(target, delta.to_dict())
    return target


def load_risk_delta(run_dir_or_path: str | Path) -> RiskDelta | None:
    raw = Path(run_dir_or_path)
    path = raw if raw.name == RISK_DELTA_FILENAME else raw / RISK_DELTA_FILENAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, Mapping) or int(data.get("schema_version") or 0) != RISK_DELTA_SCHEMA_VERSION:
        return None
    return RiskDelta.from_dict(data)


def finalize_incremental_run(
    ws: Any,
    store: Any,
    *,
    run_id: str,
    run_dir: str | Path | None,
    chains: Sequence[AttackChain],
    inc_ctx: Any | None = None,
    runs_dir: str | Path | None = None,
) -> tuple[Any, RiskDelta | None]:
    """Build & persist asset_manifest.json, graph_snapshot.json, and optional risk_delta.json."""
    manifest = build_asset_manifest(ws, store, run_id=run_id)
    delta: RiskDelta | None = None
    target_dir = Path(run_dir) if run_dir is not None else (
        Path(runs_dir) / run_id if runs_dir is not None else Path(ws.root_dir) / "runs" / run_id
    )
    if run_dir is not None or runs_dir is not None:
        save_asset_manifest(manifest, target_dir)
        if isinstance(store, SecurityGraph):
            save_graph_snapshot(store, target_dir / RUN_GRAPH_SNAPSHOT_NAME, project_id=ws.project_id)
    if inc_ctx is not None and inc_ctx.base_run_dir is not None and inc_ctx.base_run_dir.is_dir():
        if getattr(inc_ctx.plan, "is_noop", False):
            delta = RiskDelta(
                base_run_id=str(inc_ctx.base_run_id or inc_ctx.base_run_dir.name),
                curr_run_id=run_id,
                skipped_summary=dict(inc_ctx.skipped_summary or {}),
            )
        else:
            curr_nodes = store.list_nodes(project_id=ws.project_id) if store is not None else []
            delta = compute_risk_delta(
                inc_ctx.base_run_dir,
                {"run_id": run_id, "chains": list(chains), "nodes": curr_nodes},
                change_set=inc_ctx.change_set,
                skipped_summary=inc_ctx.skipped_summary,
            )
        if run_dir is not None or runs_dir is not None:
            save_risk_delta(delta, target_dir)
    return manifest, delta


__all__ = [
    "RISK_DELTA_FILENAME",
    "RISK_DELTA_SCHEMA_VERSION",
    "RiskDelta",
    "compute_risk_delta",
    "finalize_incremental_run",
    "load_risk_delta",
    "save_risk_delta",
]
