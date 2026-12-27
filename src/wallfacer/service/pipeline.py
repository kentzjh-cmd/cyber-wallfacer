"""Shared workspace pipeline application service unifying CLI and Web workflows."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    LiteralSecretRedactor,
    LLMClient,
    Redactor,
    enforce_verdict_evidence,
)
from wallfacer.agentcore.confinement import confined_file_fingerprint, normalize_roots
from wallfacer.agentcore.layer_freshness import (
    collect_layer_snapshots,
    degrade_gates_on_skewed_layers,
    resolve_freshness_policy,
)
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.closure.brief import select_remediation_option
from wallfacer.deduction import (
    CodeAuditAgent,
    CodeAuditReport,
    CollaborationReport,
    WallbreakerDeductionEngine,
    resolve_workspace_code_roots,
)
from wallfacer.deduction import compose_chains as compose_multi_vulnerability_chains
from wallfacer.graph import (
    ConfigReconAgent,
    ConfigReconReport,
    DeterministicEntityAligner,
    GraphStore,
    LLMEntityAligner,
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    resolve_workspace_config_roots,
)
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ControlLayer,
    ExplorationEdgeType,
    ExplorationStatus,
    GateVerdict,
    GraphProvenance,
    KillChainStage,
    NodeType,
    ProofOfClosureResult,
    RelationType,
    SecurityEdge,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.observability import current_log_context, get_logger, log_context
from wallfacer.paths import asset_fingerprint, semantic_asset_fingerprint
from wallfacer.sandbox import TwinSandbox, VerificationSandbox, build_workspace_sandbox
from wallfacer.service.review_queue import (
    invalidate_stale_reviews,
    resolve_workspace_review_roots,
)
from wallfacer.workspace import (
    LocalWorkspaceManager,
    WorkspaceStatus,
    append_exploration_records,
    load_env_local,
    load_exploration_records,
)

_logger = get_logger(__name__)

_FINGERPRINT_RANK: dict[str, int] = {"identity": 0, "semantic": 1, "content": 2}


def _exploration_record_key(record: dict[str, Any]) -> str:
    """Return a stable identity of one exploration record for de-duplication."""
    kind = str(record.get("kind") or "")
    if kind == "node":
        payload: list[Any] = [
            "node",
            record.get("node_id"),
            record.get("status"),
            record.get("summary"),
            record.get("attributes"),
            record.get("evidence"),
        ]
    elif kind == "edge":
        payload = [
            "edge",
            record.get("source_id"),
            record.get("target_id"),
            record.get("edge_type"),
            record.get("attributes"),
        ]
    elif kind == "anchor":
        payload = ["anchor", record.get("exploration_node_id"), record.get("asset_node_id")]
    else:
        payload = [kind, record.get("covered_assets"), record.get("total_assets")]
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)


def merge_unique_edges(
    existing: Sequence[SecurityEdge],
    incoming: Sequence[SecurityEdge],
) -> list[SecurityEdge]:
    """Deduplicate edges by ``(source_id, target_id, relation)`` keeping the latest edge."""
    by_key: dict[tuple[str, str, str], SecurityEdge] = {}
    for edge in (*existing, *incoming):
        rel_val = (
            edge.relation.value
            if isinstance(edge.relation, RelationType)
            else str(edge.relation)
        )
        by_key[(edge.source_id, edge.target_id, rel_val)] = edge
    return list(by_key.values())


def resolve_workspace_collaboration_roots(ws: WorkspaceConfig) -> tuple[Path, ...]:
    """Merge workspace code roots and config roots for Stage 3/4 collaboration tools."""
    return tuple(
        dict.fromkeys(
            (
                *resolve_workspace_code_roots(ws),
                *resolve_workspace_config_roots(ws),
            )
        )
    )


@dataclass(frozen=True, slots=True)
class ExplorationResume:
    """Decision record of one explicit exploration resume.

    reused_intent_ids are refuted intents whose assets did not change, so the
    resume may skip them. invalidated_intent_ids are refuted intents whose
    assets changed, so they must be re-explored even though they were refuted.
    """

    run_id: str
    graph: ExplorationGraph
    reused_intent_ids: tuple[str, ...] = ()
    invalidated_intent_ids: tuple[str, ...] = ()
    open_hint_ids: tuple[str, ...] = ()
    unchanged_asset_ids: tuple[str, ...] = ()
    changed_asset_ids: tuple[str, ...] = ()
    reusable_gate_keys: tuple[tuple[str, str], ...] = ()
    """Chain and gate ids whose refutation still holds and may be skipped."""

    def summary(self) -> dict[str, Any]:
        """Return a JSON-serialisable summary of the resume decision."""
        return {
            "run_id": self.run_id,
            "reused_intents": list(self.reused_intent_ids),
            "invalidated_intents": list(self.invalidated_intent_ids),
            "open_hints": list(self.open_hint_ids),
            "unchanged_assets": list(self.unchanged_asset_ids),
            "changed_assets": list(self.changed_asset_ids),
            "reusable_gates": [list(key) for key in self.reusable_gate_keys],
            "coverage": self.graph.coverage(),
        }


class WorkspacePipelineService:
    """Shared application service orchestrating sync, align, audit, deduce, verify, and close."""

    def __init__(
        self,
        manager: LocalWorkspaceManager | None = None,
        aligner: DeterministicEntityAligner | None = None,
        engine: WallbreakerDeductionEngine | None = None,
        planner: MinimalCostClosurePlanner | None = None,
    ) -> None:
        self.manager = manager or LocalWorkspaceManager()
        self.aligner = aligner or DeterministicEntityAligner()
        self.engine = engine or WallbreakerDeductionEngine()
        self.planner = planner or MinimalCostClosurePlanner()

    # ------------------------------------------------------------------
    # Run-scoped exploration lineage (M12-1 / M12-2)
    # ------------------------------------------------------------------
    def create_exploration(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
    ) -> ExplorationGraph:
        """Create the run-scoped exploration lineage of one workspace."""
        graph = ExplorationGraph(project_id=ws.project_id)
        graph.total_assets = len(store.list_nodes(project_id=ws.project_id))
        self._ensure_run_goal(graph, ws)
        return graph

    @staticmethod
    def _ensure_run_goal(graph: ExplorationGraph, ws: WorkspaceConfig) -> None:
        """Make sure the run carries exactly one root goal node."""
        goal_id = f"goal:{ws.project_id}:run"
        if graph.get_node(goal_id) is not None:
            return
        graph.record_goal(
            f"explore the attack surface of {ws.project_id}",
            node_id=goal_id,
            attributes={"origin": "run", "project_id": ws.project_id},
        )

    def record_chain_lineage(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        graph: ExplorationGraph,
        chains: Sequence[AttackChain],
    ) -> None:
        """Record the deduced attack chains as facts and open intents of the run."""
        for chain in chains:
            fact_id = f"fact:{ws.project_id}:chain:{chain.chain_id}"
            if graph.get_node(fact_id) is not None:
                continue
            canonical_file, content_fp = self._asset_content_fingerprint(
                ws, store, chain.target_node_id
            )
            attributes: dict[str, Any] = {
                "origin": "deduce",
                "chain_id": chain.chain_id,
                "status": chain.status.value,
                "impact_level": chain.impact_level.value,
                "target_node_id": chain.target_node_id,
                "asset_fingerprint": asset_fingerprint(chain.target_node_id),
            }
            if content_fp:
                attributes["asset_file"] = canonical_file
                attributes["asset_content_fingerprint"] = content_fp
            fact = graph.record_fact(
                f"deduced attack chain {chain.chain_id}",
                node_id=fact_id,
                summary=f"{chain.anchor_mode.value} chain anchored at {chain.target_node_id}",
                attributes=attributes,
            )
            graph.record_anchor(fact.node_id, chain.target_node_id)
            if chain.status == ChainStatus.NEEDS_SANDBOX_CHECK:
                intent = graph.record_intent(
                    f"verify chain {chain.chain_id} inside the sandbox",
                    node_id=f"intent:{ws.project_id}:chain:{chain.chain_id}",
                    attributes={"origin": "deduce", "chain_id": chain.chain_id},
                )
                graph.record_edge(intent.node_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)

    def record_gate_verification_lineage(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        graph: ExplorationGraph,
        chain: AttackChain,
        gate: Any,
    ) -> str:
        """Record a verified gate's exploration intent and fingerprint for incremental resume."""
        asset_node_id = str(getattr(gate, "node_id", "") or chain.target_node_id or "")
        intent_id = f"intent:{ws.project_id}:gate:{chain.chain_id}:{gate.gate_id}"
        attributes: dict[str, Any] = {
            "origin": "verify",
            "chain_id": chain.chain_id,
            "gate_id": gate.gate_id,
            "verdict": gate.verdict.value,
        }
        if asset_node_id:
            attributes["asset_fingerprint"] = asset_fingerprint(asset_node_id)
            canonical_file, content_fp = self._asset_content_fingerprint(ws, store, asset_node_id)
            if content_fp:
                attributes["asset_file"] = canonical_file
                attributes["asset_content_fingerprint"] = content_fp
                attributes["asset_fingerprint_kind"] = "content"
            else:
                node = store.get_node(asset_node_id, project_id=ws.project_id)
                if node is not None:
                    attributes["asset_semantic_fingerprint"] = semantic_asset_fingerprint(
                        node.node_type.value,
                        node.layer.value,
                        node.attributes,
                    )
                    attributes["asset_fingerprint_kind"] = "semantic"
        if graph.get_node(intent_id) is None:
            graph.record_intent(
                f"verify gate {gate.gate_id} of chain {chain.chain_id}",
                node_id=intent_id,
                summary=f"verified {gate.stage.value} gate ({gate.verdict.value})",
                attributes=attributes,
            )
        else:
            graph.annotate(intent_id, attributes)
        if asset_node_id:
            graph.record_anchor(intent_id, asset_node_id)
        if gate.verdict == GateVerdict.BLOCKED:
            graph.set_status(intent_id, ExplorationStatus.REFUTED)
        elif gate.verdict == GateVerdict.BYPASSED:
            graph.set_status(intent_id, ExplorationStatus.CLOSED)
        return intent_id

    def _workspace_roots(self, ws: WorkspaceConfig) -> tuple[Path, ...]:
        """Return the confined roots of one workspace (code and configuration)."""
        return normalize_roots(
            ws.root_dir,
            (
                *resolve_workspace_code_roots(ws),
                *resolve_workspace_config_roots(ws),
            ),
        )

    def _asset_content_fingerprint(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        asset_node_id: str,
    ) -> tuple[str, str]:
        """Return the canonical coordinate and content fingerprint of one asset file."""
        node = store.get_node(asset_node_id, project_id=ws.project_id)
        if node is None:
            return "", ""
        file_attr = str(node.attributes.get("file") or "")
        if not file_attr.strip():
            return "", ""
        return confined_file_fingerprint(self._workspace_roots(ws), file_attr)

    def _current_content_fingerprints(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
    ) -> dict[str, str]:
        """Return the current content fingerprint of every file-backed asset.

        Assets without a readable file are absent from the mapping: they are
        compared by identity instead, so a file that disappeared changes the
        fingerprint instead of silently keeping the previous verdict alive.
        """
        roots = self._workspace_roots(ws)
        current: dict[str, str] = {}
        for node in store.list_nodes(project_id=ws.project_id):
            file_attr = str(node.attributes.get("file") or "")
            if not file_attr.strip():
                continue
            _canonical, content_fp = confined_file_fingerprint(roots, file_attr)
            if content_fp:
                current[node.node_id] = content_fp
        return current

    def _current_semantic_fingerprints(
        self,
        store: GraphStore,
        project_id: str,
    ) -> dict[str, str]:
        """Return the current semantic fingerprint of every asset node.

        Non-file assets (WAF policies, EDR policies, IAM roles, cloud security
        groups) carry no content to hash, so their fingerprint is derived from
        the canonical snapshot of their attributes. A policy drifting from block
        to detect_only therefore changes the fingerprint instead of staying
        invisible to an incremental resume.
        """
        current: dict[str, str] = {}
        for node in store.list_nodes(project_id=project_id):
            current[node.node_id] = semantic_asset_fingerprint(
                node.node_type.value,
                node.layer.value,
                node.attributes,
            )
        return current

    @staticmethod
    def _recorded_asset_fingerprints(graph: ExplorationGraph) -> dict[str, tuple[str, str]]:
        """Return the recorded (kind, value) fingerprint of every anchored asset.

        The kind matters: a content fingerprint is compared against the current
        file content, a semantic fingerprint against the current attribute
        snapshot of a non-file asset, and an identity fingerprint against the
        asset identity alone. The strongest recorded kind wins, because a
        content fingerprint detects strictly more changes than a semantic one,
        and a semantic one detects more than a bare identity.
        """
        recorded: dict[str, tuple[str, str]] = {}
        for node in graph.nodes():
            content_fp = str(node.attributes.get("asset_content_fingerprint") or "")
            semantic_fp = str(node.attributes.get("asset_semantic_fingerprint") or "")
            identity_fp = str(node.attributes.get("asset_fingerprint") or "")
            if content_fp:
                kind, value = "content", content_fp
            elif semantic_fp:
                kind, value = "semantic", semantic_fp
            elif identity_fp:
                kind, value = "identity", identity_fp
            else:
                continue
            for asset_node_id in graph.anchored_assets(node.node_id):
                existing = recorded.get(asset_node_id)
                if (
                    existing is None
                    or _FINGERPRINT_RANK[kind] > _FINGERPRINT_RANK[existing[0]]
                ):
                    recorded[asset_node_id] = (kind, value)
        return recorded

    @staticmethod
    def _invalidate_intent(
        graph: ExplorationGraph,
        intent_id: str,
        changed_assets: Sequence[str],
    ) -> None:
        """Reset one invalidated intent so it is explored again.

        A refuted intent whose asset changed is no longer refuted: its status
        is reset to open and the reason is recorded, so the next exploration
        round picks it up instead of silently reusing a stale verdict.
        """
        graph.set_status(intent_id, ExplorationStatus.OPEN)
        graph.annotate(
            intent_id,
            {
                "invalidated_by_fingerprint_change": True,
                "invalidated_assets": sorted(str(asset) for asset in changed_assets),
            },
        )

    def resume_exploration(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        run_id: str,
        runs_dir: str | Path | None = None,
    ) -> ExplorationResume:
        """Load a previous run exploration lineage and decide what may be skipped.

        Exploration state stays disposable per run by default: nothing is carried
        over unless the operator names the run to resume. A refuted intent may
        only be skipped when the canonical asset / file content fingerprints it
        was based on are unchanged.
        """
        records = load_exploration_records(ws.root_dir, run_id, runs_dir=runs_dir)
        graph = ExplorationGraph.from_records(records, project_id=ws.project_id)
        graph.total_assets = len(store.list_nodes(project_id=ws.project_id))
        self._ensure_run_goal(graph, ws)
        if not records:
            return ExplorationResume(run_id=run_id, graph=graph)

        current_node_ids = {node.node_id for node in store.list_nodes(project_id=ws.project_id)}
        current_content = self._current_content_fingerprints(ws, store)
        current_semantic = self._current_semantic_fingerprints(store, ws.project_id)
        recorded = self._recorded_asset_fingerprints(graph)

        unchanged: list[str] = []
        changed: list[str] = []
        for asset_node_id, (kind, value) in recorded.items():
            if kind == "content":
                now = current_content.get(asset_node_id, "")
            elif kind == "semantic":
                now = current_semantic.get(asset_node_id, "")
            else:
                now = (
                    asset_fingerprint(asset_node_id)
                    if asset_node_id in current_node_ids
                    else ""
                )
            if now and now == value:
                unchanged.append(asset_node_id)
            else:
                changed.append(asset_node_id)
        changed_set = set(changed)

        reused: list[str] = []
        invalidated: list[str] = []
        reusable_gate_keys: list[tuple[str, str]] = []
        for intent in graph.refuted_intents():
            anchors = graph.anchored_assets(intent.node_id)
            if not anchors or any(asset_id not in recorded for asset_id in anchors):
                # Without a recorded fingerprint the refutation cannot be proven to
                # still hold, so the intent has to be explored again.
                invalidated.append(intent.node_id)
                self._invalidate_intent(graph, intent.node_id, anchors)
                continue
            touched = [a for a in anchors if a in changed_set]
            if touched:
                invalidated.append(intent.node_id)
                self._invalidate_intent(graph, intent.node_id, touched)
            else:
                reused.append(intent.node_id)
                graph.annotate(
                    intent.node_id,
                    {"reuse_confirmed": True, "reused_assets": sorted(anchors)},
                )
                chain_id = str(intent.attributes.get("chain_id") or "")
                gate_id = str(intent.attributes.get("gate_id") or "")
                if chain_id and gate_id:
                    reusable_gate_keys.append((chain_id, gate_id))

        return ExplorationResume(
            run_id=run_id,
            graph=graph,
            reused_intent_ids=tuple(reused),
            invalidated_intent_ids=tuple(invalidated),
            open_hint_ids=tuple(hint.node_id for hint in graph.open_hints()),
            unchanged_asset_ids=tuple(sorted(unchanged)),
            changed_asset_ids=tuple(sorted(changed)),
            reusable_gate_keys=tuple(sorted(set(reusable_gate_keys))),
        )

    def _exploration_redactor(self, ws: WorkspaceConfig) -> Redactor:
        """Return the redactor used for the exploration log of one workspace.

        The workspace secret environment is masked literally, because a dynamic
        login token or session cookie is not recognisable as a credential
        pattern and would otherwise be persisted verbatim in the lineage log.
        """
        try:
            secrets = [str(value) for value in load_env_local(ws.root_dir).values()]
        except OSError:
            secrets = []
        return LiteralSecretRedactor(secrets, min_length=8)

    def persist_exploration(
        self,
        ws: WorkspaceConfig,
        graph: ExplorationGraph,
        *,
        run_id: str,
        runs_dir: str | Path | None = None,
    ) -> Path:
        """Append the exploration lineage of one run to its append-only JSONL log.

        Only records that are not on disk yet are appended, so persisting the
        same graph twice does not duplicate its edges and anchors.
        """
        redactor = self._exploration_redactor(ws)
        redacted = [redactor.redact_mapping(dict(record)) for record in graph.to_records()]
        existing = load_exploration_records(ws.root_dir, run_id, runs_dir=runs_dir)
        seen = {_exploration_record_key(record) for record in existing}
        fresh = [record for record in redacted if _exploration_record_key(record) not in seen]
        return append_exploration_records(
            ws.root_dir,
            run_id,
            fresh,
            runs_dir=runs_dir,
            redactor=redactor,
        )

    def sync_and_align(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        persist: bool = False,
    ) -> tuple[WorkspaceStatus, list[SecurityEdge]]:
        """Synchronize all configured sources into ``store`` and run deterministic alignment."""
        effective_run_id = current_log_context().get("run_id") or f"run-{uuid.uuid4().hex[:12]}"
        with log_context(project_id=ws.project_id, run_id=effective_run_id):
            self.manager.sync_sources(ws, store=store, persist=persist)
            snap_path = default_graph_snapshot_path(ws.root_dir)
            if isinstance(store, SecurityGraph) and snap_path.is_file():
                load_graph_snapshot(
                    snap_path,
                    store=store,
                    project_id=ws.project_id,
                    agent_overlay_only=True,
                )
                review_roots = resolve_workspace_review_roots(ws.root_dir, ws)
                invalidate_stale_reviews(store, review_roots, project_id=ws.project_id)
            aligned = self.aligner.align(
                store, project_id=ws.project_id, bindings=ws.deployment_bindings
            )
            status = self.manager.get_status(ws, store=store)
            _logger.info(
                "Workspace synchronized and aligned",
                extra={
                    "event": "pipeline.sync_and_align",
                    "fields": {
                        "nodes": status.node_count,
                        "edges": status.edge_count,
                        "aligned_edges": len(aligned),
                    },
                },
            )
            return status, aligned

    def collector_state_fingerprint(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
    ) -> str:
        """Compute a deterministic fingerprint of the freshly synced collector graph.

        Call this immediately after ``sync_sources`` (before loading any prior
        run checkpoint graph) so the resulting digest captures all source files
        and collector attributes without being affected by later agent writes.
        """
        content_fps = self._current_content_fingerprints(ws, store)
        semantic_fps = self._current_semantic_fingerprints(store, ws.project_id)
        rows = sorted(
            (
                node.node_id,
                content_fps.get(node.node_id, ""),
                semantic_fps.get(node.node_id, ""),
            )
            for node in store.list_nodes(project_id=ws.project_id)
            if node.provenance == GraphProvenance.COLLECTOR
        )
        source_file_rows: list[tuple[str, str]] = []
        ws_root = Path(ws.root_dir).resolve()
        roots = self._workspace_roots(ws)
        seen_paths: set[Path] = set()
        for src in ws.sources:
            if src.layer == ControlLayer.CODE or not (src.location or "").strip():
                continue
            loc = Path(str(src.location).strip())
            resolved = loc.resolve() if loc.is_absolute() else (ws_root / loc).resolve()
            candidates: list[Path] = []
            if resolved.is_file():
                candidates.append(resolved)
            elif resolved.is_dir():
                for child in sorted(resolved.rglob("*")):
                    if child.is_file() and len(candidates) < 200:
                        candidates.append(child)
            for cand in candidates:
                if cand in seen_paths:
                    continue
                seen_paths.add(cand)
                canonical, content_fp = confined_file_fingerprint(roots, str(cand))
                if content_fp:
                    source_file_rows.append((canonical or cand.name, content_fp))
        source_file_rows.sort()

        payload = json.dumps(
            {
                "project_id": ws.project_id,
                "collector_nodes": rows,
                "source_files": source_file_rows,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]

    def stage_input_fingerprint(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        stage: str,
        *,
        collector_fingerprint: str,
        exploration: ExplorationGraph | None = None,
    ) -> str:
        """Compute an invariant pre-stage input fingerprint for stage-level checkpoint resume.

        The digest depends strictly on inputs produced *before* ``stage`` runs so
        it matches on resume after ``stage`` writes its own nodes/edges into
        ``store``, while invalidating immediately if any upstream file, config,
        or prior stage output changed.
        """
        stage_key = stage.strip().lower()
        if stage_key == "recon":
            return collector_fingerprint

        nodes = store.list_nodes(project_id=ws.project_id)
        recon_nodes = sorted(
            (n.node_id, n.node_type.value, n.layer.value, str(n.attributes.get("file") or ""))
            for n in nodes
            if n.layer != ControlLayer.CODE and n.provenance == GraphProvenance.AGENT_ANCHORED
        )
        handoff_hints: list[tuple[str, str, str]] = []
        if exploration is not None:
            for hint in exploration.open_hints():
                if (
                    str((hint.attributes or {}).get("handoff_target") or "").strip().lower()
                    == "code_audit"
                ):
                    handoff_hints.append((hint.node_id, hint.title, hint.summary[:200]))
            handoff_hints.sort()

        if stage_key == "audit":
            payload = json.dumps(
                {
                    "collector": collector_fingerprint,
                    "recon_nodes": recon_nodes,
                    "handoff_hints": handoff_hints,
                },
                sort_keys=True,
                ensure_ascii=False,
            )
            return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]

        # deduce stage depends on collector + recon + code-audit outputs (excluding
        # stateful runtime observations/sinks written by deduce itself).
        code_sinks = sorted(
            (
                n.node_id,
                str(n.attributes.get("file") or ""),
                int(n.attributes.get("line") or 0),
                str(n.attributes.get("vuln_type") or ""),
                n.review_status.value,
            )
            for n in nodes
            if n.node_type == NodeType.CODE_SINK
            and not n.node_id.startswith(("sink:stateful:", "obs:stateful:"))
            and str(n.attributes.get("detector") or "") != "wallbreaker-agent"
        )
        payload = json.dumps(
            {
                "collector": collector_fingerprint,
                "recon_nodes": recon_nodes,
                "handoff_hints": handoff_hints,
                "code_sinks": code_sinks,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]

    def recon_config(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        llm_client: LLMClient | None = None,
        target_files: Sequence[str] | None = None,
        run_deterministic: bool = True,
        fast_align: bool = False,
        budget: AgentBudget | None = None,
        exploration: ExplorationGraph | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        completed_batch_fingerprints: Mapping[str, str] | None = None,
        on_batch_complete: Callable[[str, str, Any, str | None], None] | None = None,
    ) -> tuple[ConfigReconReport, list[SecurityEdge]]:
        """Run deterministic and optional ConfigReconAgent / LLMEntityAligner cross-layer alignment."""
        aligned_edges: list[SecurityEdge] = []
        if run_deterministic:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                self.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )

        config_roots = resolve_workspace_config_roots(ws)
        effective_llm = llm_client
        if fast_align and llm_client is not None:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                LLMEntityAligner(llm_client).align(store, project_id=ws.project_id),
            )
            effective_llm = None

        report = ConfigReconAgent(
            llm_client=effective_llm,
            workspace_root=ws.root_dir,
            budget=budget,
            allowed_roots=config_roots,
            run_deterministic=False,
            bindings=ws.deployment_bindings,
            exploration=exploration,
        ).recon(
            store,
            project_id=ws.project_id,
            target_files=target_files,
            on_progress=on_progress,
            completed_batch_fingerprints=completed_batch_fingerprints,
            on_batch_complete=on_batch_complete,
        )
        aligned_edges = merge_unique_edges(aligned_edges, report.created_edges)
        if report.discovered_node_ids or report.enriched_node_ids:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                self.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )
        return report, aligned_edges

    def audit_code(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        llm_client: LLMClient | None = None,
        target_files: Sequence[str] | None = None,
        pre_align: bool = True,
        exploration: ExplorationGraph | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        completed_batch_fingerprints: Mapping[str, str] | None = None,
        on_batch_complete: Callable[[str, str, Any, str | None], None] | None = None,
    ) -> tuple[CodeAuditReport, list[SecurityEdge]]:
        """Execute deterministic and optional CodeAuditAgent inspection on workspace code."""
        aligned_edges: list[SecurityEdge] = []
        if pre_align:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                self.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )
        report = CodeAuditAgent(
            llm_client=llm_client,
            workspace_root=ws.root_dir,
            allowed_roots=resolve_workspace_code_roots(ws),
            exploration=exploration,
        ).audit(
            store,
            project_id=ws.project_id,
            target_files=target_files,
            on_progress=on_progress,
            completed_batch_fingerprints=completed_batch_fingerprints,
            on_batch_complete=on_batch_complete,
        )
        if report.discovered_sink_ids:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                self.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )
        return report, aligned_edges

    def deduce(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        target_node_id: str | None = None,
        assume_breach_node_id: str | None = None,
        include_crown_jewels: bool = False,
        include_cves: bool = False,
        min_cve_severity: str = "HIGH",
        detect_mode: str | None = None,
        signal_caps: Mapping[str, int] | None = None,
    ) -> list[AttackChain]:
        """Run deterministic P1->P2->P3 reverse deduction on ``ws.project_id``.

        The default path is signal-first (``deduce_all_signals``): signals from
        every layer are ranked by reachability to a high-value target plus
        impact level and capped per layer as a volume safeguard. Legacy callers
        can pass ``detect_mode="sinks"`` to keep the code-sink-only path; the
        engine's ``deduce_all_sinks()`` entry point also stays available.
        """
        effective_run_id = current_log_context().get("run_id") or f"run-{uuid.uuid4().hex[:12]}"
        mode = (detect_mode or "signals").strip().lower()
        if mode not in ("signals", "sinks"):
            raise ValueError(
                f"Unknown detect_mode {detect_mode!r}: expected 'signals' or 'sinks'."
            )
        freshness_options = (
            ws.verification.options.get("freshness")
            if isinstance(ws.verification.options, Mapping)
            else None
        )
        freshness_policy = resolve_freshness_policy(freshness_options)
        freshness_threshold = float(freshness_policy["max_time_drift_seconds"])
        with log_context(project_id=ws.project_id, run_id=effective_run_id):
            if assume_breach_node_id:
                if store.get_node(assume_breach_node_id, project_id=ws.project_id) is None:
                    raise KeyError(
                        f"Assume-breach node {assume_breach_node_id!r} not found in project {ws.project_id!r}."
                    )
                chains = self.engine.assume_breach(
                    store,
                    assume_breach_node_id,
                    project_id=ws.project_id,
                    max_time_drift_seconds=freshness_threshold,
                )
            elif target_node_id:
                chains = self.engine.deduce_chains(
                    store,
                    target_node_id,
                    project_id=ws.project_id,
                    max_time_drift_seconds=freshness_threshold,
                )
            elif mode == "sinks":
                chains = self.engine.deduce_all_sinks(
                    store,
                    project_id=ws.project_id,
                    max_time_drift_seconds=freshness_threshold,
                )
            else:
                chains = self.engine.deduce_all_signals(
                    store,
                    project_id=ws.project_id,
                    caps=signal_caps,
                    crown_jewel_ids=ws.crown_jewel_ids,
                    max_time_drift_seconds=freshness_threshold,
                )

            if include_crown_jewels and not assume_breach_node_id and not target_node_id:
                cj_chains = self.engine.deduce_from_crown_jewels(
                    store,
                    project_id=ws.project_id,
                    crown_jewel_ids=ws.crown_jewel_ids,
                    max_time_drift_seconds=freshness_threshold,
                )
                seen_paths = {tuple(c.path_node_ids) for c in chains}
                known_ids = {c.chain_id for c in chains}
                kept_cj: list[AttackChain] = []
                for c in cj_chains:
                    path_key = tuple(c.path_node_ids)
                    if path_key not in seen_paths:
                        kept_cj.append(c)
                        seen_paths.add(path_key)
                        known_ids.add(c.chain_id)
                    elif c.chain_id not in known_ids:
                        store.delete_chain(c.chain_id, project_id=ws.project_id)
                chains = [*chains, *kept_cj]

            if include_cves:
                known_ids = {c.chain_id for c in chains}
                cve_chains = self.engine.deduce_component_cves(
                    store,
                    project_id=ws.project_id,
                    code_roots=resolve_workspace_code_roots(ws),
                    min_severity=min_cve_severity,
                )
                for chain in cve_chains:
                    store.save_chain(chain)
                chains = [
                    *chains,
                    *(c for c in cve_chains if c.chain_id not in known_ids),
                ]
            # L13 / PRD §6.10: ensure every deduced chain (including CVE chains)
            # has skewed-layer effective gates downgraded to configured.
            layer_ts: dict[str, str] = {}
            for snap in collect_layer_snapshots(store.list_nodes(project_id=ws.project_id)):
                if snap.layer and snap.collected_at:
                    prev = layer_ts.get(snap.layer)
                    if prev is None or snap.collected_at > prev:
                        layer_ts[snap.layer] = snap.collected_at
            if layer_ts:
                for chain in chains:
                    degraded = degrade_gates_on_skewed_layers(
                        chain.gates,
                        layer_timestamps=layer_ts,
                        threshold_seconds=freshness_threshold,
                    )
                    if degraded:
                        if (
                            chain.pruning_decision is not None
                            and chain.pruning_decision.gate_id in degraded
                        ):
                            chain.pruning_decision = None
                        chain.refresh_status()
                        store.save_chain(chain)
            _logger.info(
                "Reverse deduction finished",
                extra={
                    "event": "pipeline.deduce",
                    "fields": {
                        "target_node_id": target_node_id or "",
                        "assume_breach_node_id": assume_breach_node_id or "",
                        "detect_mode": mode,
                        "include_crown_jewels": include_crown_jewels,
                        "include_cves": include_cves,
                        "chains": len(chains),
                    },
                },
            )
            return chains

    def compose_chains(self, chains: Sequence[AttackChain]) -> list[Any]:
        """Compose chains through capability handoff (N4-3, PRD §6.4).

        Additive: returns one ``ChainComposition`` per (prefix -> suffix)
        capability handoff across the supplied chains.  A workspace whose chains
        do not hand capabilities over returns an empty list, so callers that do
        not want compositions are unaffected.
        """
        return compose_multi_vulnerability_chains(chains)

    def evaluate_pr_gate(
        self,
        ws: WorkspaceConfig,
        chains: Sequence[AttackChain],
        *,
        baseline_keys: Collection[str] | Mapping[str, Any] | None = None,
        changed_paths: Sequence[str] | None = None,
    ) -> Any:
        """Evaluate the diff-aware PR gate over ``chains`` (N2-2)."""
        from wallfacer.service.diff_gate import evaluate_pr_gate

        return evaluate_pr_gate(
            chains,
            baseline_keys=baseline_keys,
            changed_paths=changed_paths,
            project_id=ws.project_id,
        )

    def collaborate(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        sandbox: VerificationSandbox | None = None,
        sandbox_kind: str | None = None,
        target_node_id: str | None = None,
        initial_chains: Sequence[AttackChain] | None = None,
        llm_client: LLMClient | None = None,
        budget: CollaborationBudget | None = None,
        auto_close: bool = False,
        include_mitigated: bool = False,
        include_cves: bool = False,
        min_cve_severity: str = "HIGH",
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        exploration: ExplorationGraph | None = None,
        reusable_gate_keys: Sequence[tuple[str, str]] = (),
    ) -> CollaborationReport:
        """Run unified Stage 3+4 verification and optional closure via AsyncCollaborationCoordinator."""
        effective_run_id = current_log_context().get("run_id") or f"run-{uuid.uuid4().hex[:12]}"
        with log_context(project_id=ws.project_id, run_id=effective_run_id):
            active_sandbox = sandbox or build_workspace_sandbox(
                store, ws, sandbox_kind=sandbox_kind
            )
            try:
                additional_chains: list[AttackChain] = []
                if include_cves:
                    additional_chains = list(
                        self.engine.deduce_component_cves(
                            store,
                            project_id=ws.project_id,
                            code_roots=resolve_workspace_code_roots(ws),
                            min_severity=min_cve_severity,
                        )
                    )
                    for chain in additional_chains:
                        store.save_chain(chain)
                from wallfacer.legacy.collaboration import AsyncCollaborationCoordinator

                coordinator = AsyncCollaborationCoordinator(
                    store=store,
                    project_id=ws.project_id,
                    sandbox=active_sandbox,
                    llm_client=llm_client,
                    workspace_root=ws.root_dir,
                    allowed_roots=resolve_workspace_collaboration_roots(ws),
                    budget=budget,
                    deduction_engine=self.engine,
                    auto_close=auto_close,
                    closure_planner=self.planner,
                    on_progress=on_progress,
                    exploration=exploration,
                    reusable_gate_keys=tuple(reusable_gate_keys),
                )
                report = coordinator.run_sync(
                    anchor_node_id=target_node_id,
                    initial_chains=initial_chains,
                    include_mitigated=include_mitigated,
                    additional_chains=additional_chains or None,
                )
            finally:
                if sandbox is None and isinstance(active_sandbox, TwinSandbox):
                    active_sandbox.close()
            _logger.info(
                "Collaboration pipeline finished",
                extra={
                    "event": "pipeline.collaborate",
                    "fields": {
                        "chains": len(report.chains),
                        "probes_sent": report.telemetry.probes_sent,
                        "waf_triggered": report.telemetry.waf_triggered,
                        "wasted_probes": report.telemetry.wasted_probes,
                        "unexecuted_probes": report.telemetry.unexecuted_probes,
                        "preflight_rejections": report.telemetry.preflight_rejections,
                        "sandbox_backend": report.telemetry.sandbox_backend,
                        "total_tokens": report.telemetry.total_tokens,
                        "elapsed_ms": report.telemetry.elapsed_ms,
                    },
                },
            )
            return report

    def verify_chains(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        chains: Sequence[AttackChain],
        *,
        chain_id: str | None = None,
        sandbox: VerificationSandbox | None = None,
        sandbox_kind: str | None = None,
        skip_mitigated: bool = False,
        skip_sandbox_confirmed: bool = True,
        include_closed: bool = False,
        raise_if_missing: bool = False,
        exploration: ExplorationGraph | None = None,
        skip_gate_keys: Collection[tuple[str, str]] = (),
    ) -> tuple[list[AttackChain], list[dict[str, Any]]]:
        """Replay WAF / initial-access gates for selected chains inside the workspace sandbox."""
        verifier = sandbox or build_workspace_sandbox(store, ws, sandbox_kind=sandbox_kind)
        selected = [c for c in chains if chain_id is None or c.chain_id == chain_id]
        if raise_if_missing and chain_id is not None and not selected:
            raise KeyError(f"Chain {chain_id!r} not found.")

        skip_keys = set(skip_gate_keys)
        replay_results: list[dict[str, Any]] = []
        try:
            for chain in selected:
                was_closed = chain.status == ChainStatus.CLOSED
                if was_closed and not include_closed:
                    continue
                if skip_mitigated and chain.status == ChainStatus.MITIGATED:
                    continue
                if chain.status == ChainStatus.MITIGATED and any(
                    (chain.chain_id, g.gate_id) in skip_keys for g in chain.gates
                ):
                    continue
                ordered = chain.ordered_gates()
                vuln_type = (
                    chain.exploit_hypothesis.vuln_type.strip().upper()
                    if chain.exploit_hypothesis is not None
                    else ""
                )
                stage_order = (
                    (KillChainStage.INITIAL_ACCESS, KillChainStage.WAF_BYPASS)
                    if vuln_type in ("IDOR", "AUTH_BYPASS")
                    else (KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS)
                )
                candidates = [
                    g
                    for stage in stage_order
                    for g in ordered
                    if g.stage == stage
                    and (
                        not skip_sandbox_confirmed
                        or g.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                    )
                ]
                if not candidates:
                    continue
                target_gate = candidates[0]
                if (chain.chain_id, target_gate.gate_id) in skip_keys:
                    continue
                verifier.verify_gate(chain, target_gate)
                if target_gate.verdict != GateVerdict.UNKNOWN:
                    enforce_verdict_evidence(target_gate)
                    if exploration is not None:
                        self.record_gate_verification_lineage(
                            ws, store, exploration, chain, target_gate
                        )
                if was_closed and target_gate.verdict != GateVerdict.BYPASSED:
                    # Preserve CLOSED when the gate did not regress; reopen when BYPASSED.
                    chain.status = ChainStatus.CLOSED
                elif was_closed and target_gate.verdict == GateVerdict.BYPASSED:
                    chain.refresh_status()
                store.save_chain(chain)
                replay_results.append(
                    {
                        "chain_id": chain.chain_id,
                        "gate_id": target_gate.gate_id,
                        "verdict": target_gate.verdict.value,
                        "chain_status": chain.status.value,
                    }
                )
        finally:
            if sandbox is None and isinstance(verifier, TwinSandbox):
                verifier.close()
        return selected, replay_results

    def close_chains(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        chains: Sequence[AttackChain],
        *,
        chain_id: str | None = None,
        apply_sandbox: bool = False,
        sandbox: VerificationSandbox | None = None,
        sandbox_kind: str | None = None,
        only_exploitable: bool = True,
        raise_if_missing: bool = False,
    ) -> tuple[list[AttackChain], list[ProofOfClosureResult]]:
        """Plan minimal-cost remediations and optionally verify closure inside the sandbox."""
        from wallfacer.sandbox.live import LiveHttpSandbox

        closer: VerificationSandbox | None = None
        owns_closer = False
        selected = [c for c in chains if chain_id is None or c.chain_id == chain_id]
        if raise_if_missing and chain_id is not None and not selected:
            raise KeyError(f"Chain {chain_id!r} not found.")

        proofs: list[ProofOfClosureResult] = []
        try:
            for chain in selected:
                if chain.status == ChainStatus.CLOSED:
                    continue
                if only_exploitable:
                    # A chain whose sink was confirmed by the sandbox deserves a
                    # remediation plan for its bypassed gates even when a later
                    # stage is mitigated: the reachability evidence is already
                    # there, only the fix is missing.
                    sandbox_confirmed = (
                        chain.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                    )
                    if chain.status != ChainStatus.EXPLOITABLE and not sandbox_confirmed:
                        continue
                elif chain.status in (ChainStatus.MITIGATED, ChainStatus.CLOSED):
                    continue

                if isinstance(self.planner, MinimalCostClosurePlanner):
                    options = self.planner.plan_remediations(chain, store=store)
                else:
                    options = self.planner.plan_remediations(chain)
                if apply_sandbox and options:
                    if closer is None:
                        if sandbox is not None:
                            closer = sandbox
                        else:
                            closer = build_workspace_sandbox(
                                store, ws, sandbox_kind=sandbox_kind
                            )
                            owns_closer = True
                    if isinstance(closer, LiveHttpSandbox):
                        selected_opt = select_remediation_option(options)
                        if selected_opt is not None:
                            proofs.append(self.planner.close_chain(chain, selected_opt, closer))
                    else:
                        last_proof: ProofOfClosureResult | None = None
                        for opt in options:
                            last_proof = self.planner.close_chain(chain, opt, closer)
                            if last_proof.closed:
                                break
                        if last_proof is not None:
                            proofs.append(last_proof)
                store.save_chain(chain)
        finally:
            if owns_closer and closer is not None:
                close_fn = getattr(closer, "close", None)
                if callable(close_fn):
                    close_fn()
        return selected, proofs


__all__ = [
    "WorkspacePipelineService",
    "merge_unique_edges",
    "resolve_workspace_collaboration_roots",
]
