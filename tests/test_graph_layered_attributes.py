"""Layered attribute ownership, node-level evidence, and snapshot fingerprints (Phase 0 / L4)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    ReadCodeContextTool,
    RecordCodeFindingTool,
    RegexRedactor,
    ReviewAstFindingTool,
)
from wallfacer.collectors import BaseCollector, CodeCollector, CollectorHealth
from wallfacer.deduction import CodeAuditAgent, WallbreakerDeductionEngine
from wallfacer.graph import SecurityGraph
from wallfacer.graph.attributes import (
    is_active_sink,
    is_stale_snapshot,
    is_suppressed,
    merge_attributes,
    merge_evidence,
)
from wallfacer.models import (
    AttrLayer,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.workspace.manager import LocalWorkspaceManager


def _seed_sarif(repo: Path, line: int = 5) -> None:
    """Drop a Semgrep-style SARIF finding into ``repo`` so the collector has a deterministic sink."""
    sarif_dir = repo / ".wallfacer" / "sarif"
    sarif_dir.mkdir(parents=True, exist_ok=True)
    (sarif_dir / "semgrep.sarif.json").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "Semgrep OSS",
                                "semanticVersion": "1.188.0",
                                "rules": [
                                    {
                                        "id": "python.lang.security.audit.subprocess-shell-true",
                                        "properties": {"tags": ["CWE-78: OS Command Injection"]},
                                    }
                                ],
                            }
                        },
                        "results": [
                            {
                                "ruleId": "python.lang.security.audit.subprocess-shell-true",
                                "message": {"text": "subprocess with shell=True"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "orders-api/app.py"},
                                            "region": {"startLine": line},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


def _code_config(repo: Path) -> DataSourceConfig:
    return DataSourceConfig(
        source_id="code",
        layer=ControlLayer.CODE,
        provider="semgrep-sarif",
        mode="offline_snapshot",
        location=str(repo),
        options={"repo_paths": [str(repo)]},
    )


class AttributeMergeTests(unittest.TestCase):
    """The merge policy is the contract that keeps review verdicts alive."""

    def test_deterministic_write_refreshes_its_own_keys(self) -> None:
        merged, owners = merge_attributes(
            {"vuln_type": "SQLi", "message": "old"},
            {"vuln_type": "deterministic", "message": "deterministic"},
            {"vuln_type": "SQLi", "message": "new"},
            {},
        )
        self.assertEqual(merged["message"], "new")
        self.assertEqual(owners["message"], "deterministic")

    def test_agent_write_cannot_overwrite_deterministic_facts(self) -> None:
        merged, owners = merge_attributes(
            {"message": "scanner text", "vuln_type": "SQLi"},
            {"message": "deterministic", "vuln_type": "deterministic"},
            {"message": "agent text", "vuln_type": "PATH_TRAVERSAL"},
            {"message": "agent", "vuln_type": "agent"},
        )
        self.assertEqual(merged["message"], "scanner text")
        self.assertEqual(merged["vuln_type"], "SQLi")

    def test_agent_owned_keys_survive_a_deterministic_rewrite(self) -> None:
        merged, _ = merge_attributes(
            {"review_status": "false_positive", "suppressed": True},
            {"review_status": "agent", "suppressed": "agent"},
            {"review_status": "deterministic", "suppressed": False},
            {},
        )
        self.assertEqual(merged["review_status"], "false_positive")
        self.assertTrue(merged["suppressed"])

    def test_unowned_keys_are_claimed_by_the_first_writer(self) -> None:
        merged, owners = merge_attributes({}, {}, {"x": 1}, {})
        self.assertEqual(merged["x"], 1)
        self.assertEqual(owners["x"], "deterministic")

    def test_evidence_is_additive_and_deduplicated(self) -> None:
        first = Evidence(source="sarif", location="a.py:1", summary="from sarif")
        second = Evidence(source="agent", location="a.py:1", summary="from agent")
        merged = merge_evidence((first,), (first, second))
        self.assertEqual(len(merged), 2)
        self.assertEqual({e.source for e in merged}, {"sarif", "agent"})


class StoreLayeringTests(unittest.TestCase):
    """The graph store must apply the merge policy, not blind replacement."""

    def test_resync_keeps_agent_conclusions(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "SQLi", "message": "scanner text"},
                project_id="p",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={
                    "vuln_type": "SQLi",
                    "message": "scanner text",
                    "review_status": "false_positive",
                    "suppressed": True,
                    "exploit_hypothesis": {"vector": "union"},
                },
                project_id="p",
                attr_owners={
                    "review_status": "agent",
                    "suppressed": "agent",
                    "exploit_hypothesis": "agent",
                },
            )
        )
        # deterministic re-scan
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "SQLi", "message": "scanner text v2"},
                project_id="p",
            )
        )
        node = graph.get_node("sink-1", project_id="p")
        assert node is not None
        self.assertEqual(node.attributes["message"], "scanner text v2")
        self.assertEqual(node.attributes["review_status"], "false_positive")
        self.assertTrue(node.attributes["suppressed"])
        self.assertEqual(node.attributes["exploit_hypothesis"], {"vector": "union"})

    def test_node_evidence_accumulates_across_sources(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "SQLi"},
                project_id="p",
                evidence=(Evidence(source="sarif", location="a.py:3", summary="sarif hit"),),
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "SQLi"},
                project_id="p",
                evidence=(Evidence(source="agent", location="a.py:3", summary="agent review"),),
            )
        )
        node = graph.get_node("sink-1", project_id="p")
        assert node is not None
        self.assertEqual({e.source for e in node.evidence}, {"sarif", "agent"})

    def test_suppressed_sink_is_excluded_from_deduction(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "SQLi", "suppressed": True},
                project_id="p",
            )
        )
        self.assertTrue(is_suppressed(graph.get_node("sink-1", project_id="p")))  # type: ignore[arg-type]
        self.assertEqual(WallbreakerDeductionEngine().deduce_chains(graph, "sink-1", "p"), [])


class ToolLayeringTests(unittest.TestCase):
    """Agent tooling writes into the agent layer and survives a re-scan."""

    def _workspace(self, tmp: str) -> tuple[Path, SecurityGraph, Path]:
        root = Path(tmp)
        repo = root / "orders-api"
        repo.mkdir(parents=True, exist_ok=True)
        source = repo / "app.py"
        source.write_text(
            "import subprocess\n\n\ndef handler(cmd):\n    subprocess.run(cmd, shell=True)\n",
            encoding="utf-8",
        )
        graph = SecurityGraph()
        return root, graph, source

    def test_agent_finding_survives_a_collector_resync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, graph, source = self._workspace(tmp)
            repo = root / "orders-api"
            _seed_sarif(repo)
            nodes, _ = CodeCollector().collect(_code_config(repo), project_id="p")
            for node in nodes:
                graph.upsert_node(node)
            sink = next(n for n in nodes if n.node_type == NodeType.CODE_SINK)

            tool = RecordCodeFindingTool(graph, "p", repo, RegexRedactor())
            tool.execute(
                {
                    "file_path": "app.py",
                    "start_line": 5,
                    "vuln_type": "CMD_INJECTION",
                    "sink_name": "subprocess.run",
                    "summary": "Command built from request data",
                    "confidence": 0.9,
                    "evidence_refs": ["app.py:5-5"],
                }
            )
            reviewed = graph.get_node(sink.node_id, project_id="p")
            assert reviewed is not None
            self.assertTrue(reviewed.attributes.get("agent_reviewed"))
            self.assertIn("agent_summary", reviewed.attributes)

            # deterministic re-scan of the same tree
            for node in nodes:
                graph.upsert_node(node)
            after = graph.get_node(sink.node_id, project_id="p")
            assert after is not None
            self.assertTrue(after.attributes.get("agent_reviewed"))
            self.assertEqual(
                after.attributes.get("agent_summary"),
                "Command built from request data",
            )

    def test_review_verdict_is_written_as_an_explicit_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, graph, source = self._workspace(tmp)
            repo = root / "orders-api"
            _seed_sarif(repo)
            nodes, _ = CodeCollector().collect(_code_config(repo), project_id="p")
            for node in nodes:
                graph.upsert_node(node)
            sink = next(n for n in nodes if n.node_type == NodeType.CODE_SINK)

            review = ReviewAstFindingTool(graph, "p", repo, RegexRedactor())
            review.execute(
                {
                    "sink_id": sink.node_id,
                    "file_path": "app.py",
                    "start_line": 5,
                    "verdict": "false_positive",
                    "reason": "command is a constant allow-list",
                    "evidence_refs": ["app.py:5-5"],
                }
            )
            node = graph.get_node(sink.node_id, project_id="p")
            assert node is not None
            self.assertEqual(node.attributes.get("review_status"), "false_positive")
            self.assertTrue(node.attributes.get("false_positive"))
            self.assertTrue(node.attributes.get("suppressed"))
            self.assertIn("review_evidence", node.attributes)
            self.assertTrue(node.evidence)


class SnapshotFingerprintTests(unittest.TestCase):
    """A synchronisation stamps a fingerprint and flags findings that vanished."""

    def test_sync_stamps_snapshot_and_marks_vanished_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir(parents=True, exist_ok=True)
            _seed_sarif(repo)
            manager = LocalWorkspaceManager()
            workspace = WorkspaceConfig(
                project_id="p",
                name="Layered",
                root_dir=str(root),
                repo_paths=[str(repo)],
                sources=[
                    DataSourceConfig(
                        source_id="code",
                        layer=ControlLayer.CODE,
                        provider="semgrep-sarif",
                        mode="offline_snapshot",
                        location=str(repo),
                        options={"repo_paths": [str(repo)]},
                    )
                ],
            )
            graph = SecurityGraph()
            manager.sync_sources(workspace, store=graph, persist=False)
            sinks = [n for n in graph.list_nodes(project_id=workspace.project_id) if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(len(sinks), 1)
            self.assertTrue(sinks[0].attributes.get("snapshot_id"))

            # the finding is fixed: the next scan no longer reports it
            (repo / ".wallfacer" / "sarif" / "semgrep.sarif.json").unlink()
            manager.sync_sources(workspace, store=graph, persist=False)
            stale = [
                n
                for n in graph.list_nodes(project_id=workspace.project_id)
                if n.node_type == NodeType.CODE_SINK and n.attributes.get("stale_snapshot")
            ]
            self.assertEqual(len(stale), 1)
            stale_sink = stale[0]
            self.assertTrue(is_stale_snapshot(stale_sink))
            self.assertFalse(is_active_sink(stale_sink))

            # Stale sinks must not enter deduction or CodeAuditAgent targets
            engine = WallbreakerDeductionEngine()
            self.assertEqual(engine.deduce_all_sinks(graph, project_id=workspace.project_id), [])
            self.assertEqual(engine.deduce_chains(graph, stale_sink.node_id, project_id=workspace.project_id), [])
            audit_report = CodeAuditAgent(llm_client=None, workspace_root=root, allowed_roots=[repo]).audit(
                graph, project_id=workspace.project_id
            )
            self.assertEqual(audit_report.active_sink_count, 0)
            self.assertEqual(audit_report.stale_sink_count, 1)
            self.assertEqual(audit_report.audited_targets, ())

            # Re-introducing the finding clears stale_snapshot and re-enables deduction
            _seed_sarif(repo)
            manager.sync_sources(workspace, store=graph, persist=False)
            revived = graph.get_node(stale_sink.node_id, project_id=workspace.project_id)
            assert revived is not None
            self.assertFalse(is_stale_snapshot(revived))
            self.assertIsNone(revived.attributes.get("stale_since_snapshot"))
            self.assertTrue(is_active_sink(revived))
            self.assertEqual(len(engine.deduce_all_sinks(graph, project_id=workspace.project_id)), 1)

    def test_sync_does_not_mark_agent_discovered_sinks_as_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir(parents=True, exist_ok=True)
            app = repo / "app.py"
            app.write_text(
                "import os\n\n\ndef run(cmd):\n    return os.system(cmd)\n",
                encoding="utf-8",
            )
            _seed_sarif(repo, line=1)
            manager = LocalWorkspaceManager()
            workspace = WorkspaceConfig(
                project_id="p",
                name="AgentSink",
                root_dir=str(root),
                repo_paths=[str(repo)],
                sources=[
                    DataSourceConfig(
                        source_id="code",
                        layer=ControlLayer.CODE,
                        provider="semgrep-sarif",
                        mode="offline_snapshot",
                        location=str(repo),
                        options={"repo_paths": [str(repo)]},
                    )
                ],
            )
            graph = SecurityGraph()
            manager.sync_sources(workspace, store=graph, persist=False)

            from wallfacer.agentcore.code_tools import CodeAuditSessionState

            session = CodeAuditSessionState()
            ReadCodeContextTool(root, RegexRedactor(), allowed_roots=[repo], session=session).execute(
                {"path": "orders-api/app.py", "start_line": 1, "end_line": 5}
            )
            recorded = RecordCodeFindingTool(
                graph, "p", root, RegexRedactor(), allowed_roots=[repo], session=session
            ).execute(
                {
                    "file_path": "orders-api/app.py",
                    "start_line": 5,
                    "vuln_type": "CMD_INJECTION",
                    "sink_name": "os.system",
                    "summary": "command injection",
                    "evidence_refs": ["orders-api/app.py:4-5"],
                }
            )
            agent_sink_id = str(recorded["sink_id"])

            # Next deterministic sync omits the agent sink (SARIF only covers line 1)
            manager.sync_sources(workspace, store=graph, persist=False)
            agent_sink = graph.get_node(agent_sink_id, project_id="p")
            assert agent_sink is not None
            self.assertFalse(is_stale_snapshot(agent_sink))
            self.assertTrue(is_active_sink(agent_sink))


def _node(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    name: str | None = None,
    *,
    project_id: str = "p",
    **attributes: Any,
) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=name or node_id,
        attributes=dict(attributes),
        project_id=project_id,
    )


def _edge(
    source_id: str,
    target_id: str,
    relation: RelationType,
    *,
    project_id: str = "p",
    origin: EdgeOrigin = EdgeOrigin.DETERMINISTIC,
    confidence: float = 1.0,
) -> SecurityEdge:
    return SecurityEdge(
        source_id=source_id,
        target_id=target_id,
        relation=relation,
        origin=origin,
        confidence=confidence,
        project_id=project_id,
    )


class AttributeOwnerPrecedenceTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_first_insert_attr_owners_and_manual_override_precedence(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "SQLi", "message": "semgrep msg"},
                project_id="p",
            )
        )
        first = graph.get_node("sink-1", project_id="p")
        assert first is not None
        self.assertEqual(
            first.attr_owners,
            {"vuln_type": "deterministic", "message": "deterministic"},
        )

        # Agent write cannot overwrite existing deterministic attributes, may add agent fields
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "XSS", "review_status": "confirmed"},
                attr_owners={"vuln_type": AttrLayer.AGENT.value, "review_status": AttrLayer.AGENT.value},
                project_id="p",
            )
        )
        after_agent = graph.get_node("sink-1", project_id="p")
        assert after_agent is not None
        self.assertEqual(after_agent.attributes["vuln_type"], "SQLi")
        self.assertEqual(after_agent.attributes["review_status"], "confirmed")

        # Manual override CAN replace agent-owned attribute and retains manual ownership
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"review_status": "false_positive"},
                attr_owners={"review_status": AttrLayer.MANUAL.value},
                project_id="p",
            )
        )
        after_manual = graph.get_node("sink-1", project_id="p")
        assert after_manual is not None
        self.assertEqual(after_manual.attributes["review_status"], "false_positive")
        self.assertEqual(after_manual.attr_owners["review_status"], "manual")

        # Subsequent agent write cannot revert manual verdict
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"review_status": "confirmed"},
                attr_owners={"review_status": AttrLayer.AGENT.value},
                project_id="p",
            )
        )
        final = graph.get_node("sink-1", project_id="p")
        assert final is not None
        self.assertEqual(final.attributes["review_status"], "false_positive")


class SyncSourcesUpsertOrderTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_sync_sources_two_pass_upserts_nodes_before_cross_source_edges(self) -> None:
        class _StrictEndpointStore(SecurityGraph):
            def upsert_edge(self, edge: SecurityEdge) -> None:
                if (
                    self.get_node(edge.source_id, project_id=edge.project_id) is None
                    or self.get_node(edge.target_id, project_id=edge.project_id) is None
                ):
                    return
                super().upsert_edge(edge)

            def upsert_edges_batch(self, edges: list[SecurityEdge]) -> int:  # type: ignore[override]
                kept = 0
                for edge in edges:
                    if (
                        self.get_node(edge.source_id, project_id=edge.project_id) is not None
                        and self.get_node(edge.target_id, project_id=edge.project_id) is not None
                    ):
                        super().upsert_edge(edge)
                        kept += 1
                return kept

        class _StaticCollector(BaseCollector):
            def __init__(
                self,
                layer: ControlLayer,
                nodes: list[SecurityNode],
                edges: list[SecurityEdge],
            ) -> None:
                self.layer = layer
                self._nodes = nodes
                self._edges = edges

            def health_check(self, config: DataSourceConfig) -> CollectorHealth:
                return CollectorHealth(source_id=config.source_id, ok=True, message="ok", mode=config.mode)

            def collect(
                self,
                config: DataSourceConfig,
                project_id: str = "default",
            ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
                return list(self._nodes), list(self._edges)

        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager(
                collectors={
                    ControlLayer.CODE: _StaticCollector(
                        ControlLayer.CODE,
                        [_node("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, project_id="two-pass")],
                        # Cross-source edge targeting node produced by src-2
                        [_edge("ep-1", "ctr-2", RelationType.DEPLOYED_ON, project_id="two-pass")],
                    ),
                    ControlLayer.CLOUD: _StaticCollector(
                        ControlLayer.CLOUD,
                        [_node("ctr-2", NodeType.CONTAINER, ControlLayer.CLOUD, project_id="two-pass")],
                        [],
                    ),
                }
            )
            ws = WorkspaceConfig(
                project_id="two-pass",
                name="Two Pass",
                root_dir=tmp,
                sources=[
                    DataSourceConfig(
                        source_id="src-1",
                        layer=ControlLayer.CODE,
                        provider="prov-1",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=tmp,
                    ),
                    DataSourceConfig(
                        source_id="src-2",
                        layer=ControlLayer.CLOUD,
                        provider="prov-2",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=tmp,
                    ),
                ],
            )

            strict_store = _StrictEndpointStore()
            mgr.sync_sources(ws, store=strict_store, persist=False)
            edges = strict_store.outgoing("ep-1", project_id="two-pass")
            self.assertEqual(len(edges), 1)
            self.assertEqual(edges[0].target_id, "ctr-2")


if __name__ == "__main__":
    unittest.main()
