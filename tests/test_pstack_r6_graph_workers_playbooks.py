"""Regression tests for Round 6 pstack fixes: graph, workers, playbooks, and review queue."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.graph import SecurityGraph
from wallfacer.graph.aligner import _resolve_iam_role_token
from wallfacer.graph.config_recon import ConfigReconAgent
from wallfacer.graph.llm_aligner import LLMEntityAligner
from wallfacer.graph.transitions import typed_path_node_ids
from wallfacer.models import (
    AttrLayer,
    ControlLayer,
    EdgeOrigin,
    Evidence,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.playbooks.contracts import parse_playbook_contract
from wallfacer.service.review_queue import build_review_queue
from wallfacer.workers.base import DefensiveScanIntent
from wallfacer.workers.policy import CommandRunOutput, default_subprocess_runner
from wallfacer.workers.semgrep import SemgrepWorker


class _StubLLM:
    def __init__(self, content: str) -> None:
        self._content = content

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"content": self._content, "usage": {"prompt_tokens": 1, "completion_tokens": 1}}


class PstackRound6Tests(unittest.TestCase):
    def test_upsert_edge_and_llm_aligner_preserve_higher_precedence_origin(self) -> None:
        store = SecurityGraph()
        store.upsert_node(SecurityNode("ing:1", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "ing"))
        store.upsert_node(SecurityNode("ep:1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "ep"))

        store.upsert_edge(
            SecurityEdge(
                source_id="ing:1",
                target_id="ep:1",
                relation=RelationType.EXPOSES,
                evidence=(Evidence(source="agent", location="a.py:1", summary="anchored"),),
                origin=EdgeOrigin.AGENT_ANCHORED,
                confidence=0.95,
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
            )
        )
        # Direct lower-precedence upsert must keep AGENT_ANCHORED origin & confidence.
        store.upsert_edge(
            SecurityEdge(
                source_id="ing:1",
                target_id="ep:1",
                relation=RelationType.EXPOSES,
                evidence=(Evidence(source="llm", location="b.py:2", summary="inferred"),),
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=0.1,
            )
        )
        edge = store.outgoing("ing:1")[0]
        self.assertIs(edge.origin, EdgeOrigin.AGENT_ANCHORED)
        self.assertAlmostEqual(edge.confidence, 0.95)
        self.assertEqual(len(edge.evidence), 2)

        # LLMEntityAligner must skip AGENT_ANCHORED edges.
        llm = _StubLLM(
            json.dumps(
                {
                    "edges": [
                        {
                            "source_id": "ing:1",
                            "target_id": "ep:1",
                            "relation": "EXPOSES",
                            "confidence": 0.2,
                            "reason": "downgrade attempt",
                        }
                    ]
                }
            )
        )
        aligner = LLMEntityAligner(llm, min_confidence=0.0)
        created = aligner.align(store)
        self.assertEqual(created, [])
        self.assertIs(store.outgoing("ing:1")[0].origin, EdgeOrigin.AGENT_ANCHORED)

    def test_set_node_review_status_records_attr_owners(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="ep:1",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /x",
                attributes={"auth_required": True},
                attr_owners={"auth_required": AttrLayer.DETERMINISTIC.value},
            )
        )
        updated = store.set_node_review_status(
            "ep:1",
            ReviewStatus.REFUTED,
            extra_attributes={"refutation_reason": "false_positive"},
        )
        self.assertIsNotNone(updated)
        assert updated is not None
        self.assertEqual(updated.attr_owners["refutation_reason"], AttrLayer.MANUAL.value)
        self.assertEqual(updated.attr_owners["auth_required"], AttrLayer.DETERMINISTIC.value)

    def test_ambiguous_iam_short_name_fails_closed(self) -> None:
        src = SecurityNode("ctr:1", NodeType.CONTAINER, ControlLayer.CLOUD, "app")
        r1 = SecurityNode("iam:acct-a:deployer", NodeType.IAM_ROLE, ControlLayer.CLOUD, "deployer")
        r2 = SecurityNode("iam:acct-b:deployer", NodeType.IAM_ROLE, ControlLayer.CLOUD, "deployer")
        resolved = _resolve_iam_role_token(
            "deployer",
            src,
            exact_by_token={},
            short_by_token={"deployer": [r1, r2]},
        )
        self.assertIsNone(resolved)

    def test_typed_path_node_ids_stops_at_non_traversable_hop(self) -> None:
        store = SecurityGraph()
        store.upsert_node(SecurityNode("a", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "a"))
        store.upsert_node(SecurityNode("b", NodeType.WAF_POLICY, ControlLayer.WAF, "b"))
        store.upsert_node(SecurityNode("c", NodeType.CODE_SINK, ControlLayer.CODE, "c"))
        store.upsert_edge(SecurityEdge("a", "b", RelationType.PROTECTED_BY))
        store.upsert_edge(SecurityEdge("b", "c", RelationType.CALLS))
        self.assertEqual(typed_path_node_ids(store, ["a", "b", "c"], "default"), ["a"])

    def test_config_recon_accepts_incoming_protected_by_for_waf(self) -> None:
        store = SecurityGraph()
        store.upsert_node(SecurityNode("ing:1", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "ing"))
        store.upsert_node(SecurityNode("waf:1", NodeType.WAF_POLICY, ControlLayer.WAF, "waf"))
        store.upsert_edge(SecurityEdge("ing:1", "waf:1", RelationType.PROTECTED_BY))
        candidates = ConfigReconAgent._build_recon_targets(
            store, project_id="default", normalized_targets=()
        )
        waf_reasons = [
            r
            for c in candidates
            if c["node_id"] == "waf:1"
            for r in c.get("gap_reasons", [])
        ]
        self.assertNotIn("waf_policy_unattached_to_ingress", waf_reasons)

    def test_default_subprocess_runner_caps_output_and_handles_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = default_subprocess_runner(
                [sys.executable, "-c", "print('A' * 10000)"],
                Path(td),
                timeout_seconds=5,
                env={},
                max_output_bytes=2048,
            )
            self.assertEqual(res.returncode, -1)
            self.assertFalse(res.timed_out)
            self.assertIn("exceeded 2048 byte limit", res.stderr)

            tout = default_subprocess_runner(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                Path(td),
                timeout_seconds=0.3,
                env={},
            )
            self.assertTrue(tout.timed_out)
            self.assertEqual(tout.returncode, -1)

    def test_semgrep_worker_groups_multi_root_target_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root_a = Path(td) / "repo_a"
            root_b = Path(td) / "repo_b"
            root_a.mkdir()
            root_b.mkdir()
            (root_a / "a.py").write_text("x = 1\n", encoding="utf-8")
            (root_b / "b.py").write_text("y = 2\n", encoding="utf-8")
            seen_cwds: list[str] = []

            def _runner(
                argv: tuple[str, ...],
                cwd: Path,
                timeout: float,
                env: dict[str, str],
            ) -> CommandRunOutput:
                seen_cwds.append(cwd.name)
                target = "a.py" if cwd.name == "repo_a" else "b.py"
                sarif = {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "semgrep", "rules": []}},
                            "results": [
                                {
                                    "ruleId": f"rule.{cwd.name}",
                                    "message": {"text": "test finding"},
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": target},
                                                "region": {"startLine": 1},
                                            }
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
                return CommandRunOutput(0, json.dumps(sarif), "", argv, False)

            worker = SemgrepWorker(runner=_runner)
            intent = DefensiveScanIntent(
                intent_id="i-multi",
                worker_type="semgrep",
                target_files=("repo_a/a.py", "repo_b/b.py"),
                rule_configs=("p/python",),
            )
            result = worker.execute_intent(
                intent,
                workspace_root=root_a,
                allowed_roots=[root_a, root_b],
            )
            self.assertEqual(sorted(seen_cwds), ["repo_a", "repo_b"])
            files = {
                str(n.attributes.get("file"))
                for n in result.nodes
                if n.node_type == NodeType.CODE_SINK
            }
            self.assertEqual(files, {"repo_a/a.py", "repo_b/b.py"})

    def test_parse_playbook_contract_rejects_string_false(self) -> None:
        with self.assertRaises(ValueError):
            parse_playbook_contract(
                {
                    "name": "bad",
                    "covers_vuln_types": [],
                    "touches_gates": [],
                    "verification_ceiling": "live",
                    "non_destructive_only": "false",
                },
                source="test.json",
            )

    def test_review_queue_includes_location_line_handler_on_public_entrypoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="ep:get:/admin",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /admin",
                    attributes={
                        "auth_required": None,
                        "file": "app/routes.js",
                        "line": 42,
                        "handler": "getAdmin",
                    },
                )
            )
            queue = build_review_queue(td, store=store, revalidate_anchors=False)
            ep_items = [i for i in queue["items"] if i["kind"] == "public_entrypoint"]
            self.assertEqual(len(ep_items), 1)
            self.assertEqual(ep_items[0]["location"], "app/routes.js")
            self.assertEqual(ep_items[0]["line"], 42)
            self.assertEqual(ep_items[0]["handler"], "getAdmin")


if __name__ == "__main__":
    unittest.main()
