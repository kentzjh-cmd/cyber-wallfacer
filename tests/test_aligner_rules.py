"""Unit, boundary, regression, and fixed-seed property tests for declarative alignment rules."""

from __future__ import annotations

import json
import random
import unittest
from pathlib import Path
from typing import Any

from wallfacer.graph import (
    DEFAULT_ALIGNMENT_RULES,
    AlignmentRule,
    DeterministicEntityAligner,
    LLMEntityAligner,
    SecurityGraph,
    find_unaligned_nodes,
)
from wallfacer.models import (
    ControlLayer,
    DeploymentBinding,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.workspace import LocalWorkspaceManager

_ORDERS_BENCHMARK = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _node(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    name: str | None = None,
    **attributes: object,
) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=name or node_id,
        attributes=dict(attributes),
        project_id="p",
    )


def _align_with_rule(rule_id: str, *nodes: SecurityNode, bindings: tuple[DeploymentBinding, ...] = ()) -> SecurityGraph:
    rule = next(r for r in DEFAULT_ALIGNMENT_RULES if r.rule_id == rule_id)
    graph = SecurityGraph()
    for node in nodes:
        graph.upsert_node(node)
    DeterministicEntityAligner(rules=(rule,)).align(graph, project_id="p", bindings=bindings)
    return graph


class AlignmentRegistryTests(unittest.TestCase):
    def test_default_registry_contains_eleven_unique_rules(self) -> None:
        rule_ids = [r.rule_id for r in DEFAULT_ALIGNMENT_RULES]
        self.assertEqual(len(rule_ids), 11)
        self.assertEqual(len(set(rule_ids)), 11)
        aligner = DeterministicEntityAligner()
        self.assertEqual(aligner.rules, DEFAULT_ALIGNMENT_RULES)

    def test_custom_rule_subset_runs_only_selected_rule(self) -> None:
        only_rule3 = tuple(r for r in DEFAULT_ALIGNMENT_RULES if r.rule_id == "code_deployed_on_container")
        graph = SecurityGraph()
        for n in (
            _node("ing", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, path_prefix="/api", service="orders"),
            _node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /api/x", path="/api/x", service="orders"),
            _node("ctr", NodeType.CONTAINER, ControlLayer.HOST, service="orders"),
        ):
            graph.upsert_node(n)
        edges = DeterministicEntityAligner(rules=only_rule3).align(graph, project_id="p")
        self.assertEqual(len(edges), 1)
        self.assertEqual((edges[0].source_id, edges[0].relation, edges[0].target_id), ("ep", RelationType.DEPLOYED_ON, "ctr"))
        self.assertIsInstance(only_rule3[0], AlignmentRule)

    def test_binding_declared_deployed_on_feeds_loopback_resolution_in_single_align(self) -> None:
        graph = SecurityGraph()
        for n in (
            _node(
                "ing-proxy",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                upstream_targets=["http://127.0.0.1:8080"],
                network_scope="prod",
            ),
            _node(
                "host-1",
                NodeType.HOST,
                ControlLayer.HOST,
                name="proxy-host",
                ip="10.0.0.5",
                ports=[8080],
                network_scope="prod",
            ),
            _node(
                "ctr-1",
                NodeType.CONTAINER,
                ControlLayer.HOST,
                name="orders-container",
                ports=[8080],
                network_scope="prod",
            ),
        ):
            graph.upsert_node(n)

        binding = DeploymentBinding(
            binding_id="b-loopback",
            container_ids=("ctr-1",),
            host_ids=("host-1",),
            proxy_host="10.0.0.5",
            ingress_ids=("ing-proxy",),
            network_scope="prod",
        )
        edges = DeterministicEntityAligner().align(graph, project_id="p", bindings=(binding,))
        sigs = {(e.source_id, e.relation, e.target_id) for e in edges}
        self.assertIn(("ing-proxy", RelationType.DEPLOYED_ON, "host-1"), sigs)
        self.assertIn(("ctr-1", RelationType.DEPLOYED_ON, "host-1"), sigs)
        self.assertIn(("ing-proxy", RelationType.ALLOWS_TRAFFIC, "ctr-1"), sigs)
        self.assertIn(("ing-proxy", RelationType.ALLOWS_TRAFFIC, "host-1"), sigs)


class AlignmentPerRuleBoundaryTests(unittest.TestCase):
    # Rule 1: ingress_exposes_endpoint
    def test_rule1_ingress_exposes_endpoint_boundaries(self) -> None:
        g_prefix = _align_with_rule(
            "ingress_exposes_endpoint",
            _node("ing", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, path_prefix="/api/v1"),
            _node("ep-exact", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/api/v1", path="/api/v1"),
            _node("ep-sub", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/api/v1/orders", path="/api/v1/orders"),
            _node("ep-diff-svc", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/api/v1/other", path="/api/v1/other", service="billing"),
            _node("ing-svc", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, path_prefix="/api/v1", service="orders"),
        )
        self.assertEqual({e.target_id for e in g_prefix.outgoing("ing", "p")}, {"ep-exact", "ep-sub", "ep-diff-svc"})
        # ing-svc rejects ep-diff-svc because services conflict
        self.assertEqual({e.target_id for e in g_prefix.outgoing("ing-svc", "p")}, {"ep-exact", "ep-sub"})

        # Root rewrite guard: rewrite "/$1" (normalize -> "/") must NOT match unrelated service unless service matches,
        # whereas literal rewrite "/" matches, and service-only matches when both prefixes are empty.
        g_rewrite = _align_with_rule(
            "ingress_exposes_endpoint",
            _node("ing-root-regex", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, rewrite_target="/$1"),
            _node("ing-root-lit", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, rewrite_target="/"),
            _node("ing-svc-only", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, service="orders"),
            _node("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/items", path="/items", service="billing"),
            _node("ep-2", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/orders", path="/orders", service="orders"),
        )
        self.assertEqual(g_rewrite.outgoing("ing-root-regex", "p"), [])
        self.assertEqual({e.target_id for e in g_rewrite.outgoing("ing-root-lit", "p")}, {"ep-1", "ep-2"})
        self.assertEqual({e.target_id for e in g_rewrite.outgoing("ing-svc-only", "p")}, {"ep-2"})

    # Rule 2: waf_protects_ingress
    def test_rule2_waf_protects_ingress_boundaries(self) -> None:
        graph = _align_with_rule(
            "waf_protects_ingress",
            _node("waf-id", NodeType.WAF_POLICY, ControlLayer.WAF, policy_id="pol-123"),
            _node("waf-scope", NodeType.WAF_POLICY, ControlLayer.WAF, service="orders", scope_path="/api"),
            _node("ing-by-policy", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, waf_policy_id="pol-123"),
            _node("ing-by-scope", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, service="orders", path_prefix="/api/orders"),
            _node("ing-miss-scope", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, service="orders", path_prefix="/admin"),
            _node("ing-disabled", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, waf_policy_id="pol-123", waf_enabled=False),
        )
        self.assertEqual({e.target_id for e in graph.outgoing("waf-id", "p")}, {"ing-by-policy"})
        self.assertEqual({e.target_id for e in graph.outgoing("waf-scope", "p")}, {"ing-by-scope"})
        self.assertEqual(graph.incoming("ing-disabled", "p"), [])

    # Rule 3: code_deployed_on_container
    def test_rule3_code_deployed_on_container_boundaries(self) -> None:
        graph = _align_with_rule(
            "code_deployed_on_container",
            _node("sink-hit", NodeType.CODE_SINK, ControlLayer.CODE, service="orders"),
            _node("ep-hit", NodeType.CODE_ENDPOINT, ControlLayer.CODE, app="orders"),
            _node("sink-scope-miss", NodeType.CODE_SINK, ControlLayer.CODE, service="orders", network_scope="staging"),
            _node("ctr", NodeType.CONTAINER, ControlLayer.HOST, service="orders", network_scope="prod"),
        )
        self.assertEqual({e.source_id for e in graph.incoming("ctr", "p")}, {"sink-hit", "ep-hit"})
        self.assertEqual(graph.outgoing("sink-scope-miss", "p"), [])

    # Rule 4: container_deployed_on_host
    def test_rule4_container_deployed_on_host_boundaries(self) -> None:
        graph = _align_with_rule(
            "container_deployed_on_host",
            _node("ctr-ip", NodeType.CONTAINER, ControlLayer.HOST, host="10.0.0.5"),
            _node("ctr-miss", NodeType.CONTAINER, ControlLayer.HOST, host="10.0.0.99"),
            _node("host", NodeType.HOST, ControlLayer.HOST, "worker-1", ip="10.0.0.5"),
        )
        self.assertEqual({e.source_id for e in graph.incoming("host", "p")}, {"ctr-ip"})
        self.assertEqual(graph.outgoing("ctr-miss", "p"), [])

    # Rule 5: runtime_has_baseline
    def test_rule5_runtime_has_baseline_boundaries(self) -> None:
        graph = _align_with_rule(
            "runtime_has_baseline",
            _node("ctr", NodeType.CONTAINER, ControlLayer.HOST, image="app:1", service="orders", host="vm-1"),
            _node("host", NodeType.HOST, ControlLayer.HOST, "vm-2"),
            _node("base-img", NodeType.BASELINE_CONTROL, ControlLayer.HOST, image="app:1", service="orders"),
            _node("base-svc", NodeType.BASELINE_CONTROL, ControlLayer.HOST, service="orders"),
            _node("base-host", NodeType.BASELINE_CONTROL, ControlLayer.HOST, host="vm-2"),
            _node("base-miss", NodeType.BASELINE_CONTROL, ControlLayer.HOST, image="other:9", service="billing", host="vm-9"),
        )
        by_target = {e.target_id: e.evidence[0].summary for e in graph.outgoing("ctr", "p")}
        self.assertIn("image='app:1'", by_target["base-img"])
        self.assertEqual(by_target["base-svc"], "Matched service tag on baseline control")
        self.assertEqual({e.target_id for e in graph.outgoing("host", "p")}, {"base-host"})
        self.assertEqual(graph.incoming("base-miss", "p"), [])

    # Rule 6: runtime_monitored_by_edr
    def test_rule6_runtime_monitored_by_edr_boundaries(self) -> None:
        graph = _align_with_rule(
            "runtime_monitored_by_edr",
            _node("ctr", NodeType.CONTAINER, ControlLayer.HOST, host="vm-1", service="orders", cluster="prod-eks"),
            _node("edr-host", NodeType.EDR_AGENT, ControlLayer.EDR, host="vm-1", service="orders", cluster="prod-eks"),
            _node("edr-svc", NodeType.EDR_AGENT, ControlLayer.EDR, service="orders"),
            _node("edr-cluster", NodeType.EDR_AGENT, ControlLayer.EDR, cluster="prod-eks"),
            _node("edr-miss", NodeType.EDR_AGENT, ControlLayer.EDR, cluster="dev-eks"),
        )
        by_target = {e.target_id: e.evidence[0].summary for e in graph.outgoing("ctr", "p")}
        self.assertEqual(by_target["edr-host"], "Matched host for EDR agent")
        self.assertEqual(by_target["edr-svc"], "Matched service tag for EDR agent")
        self.assertEqual(by_target["edr-cluster"], "Matched cluster='prod-eks'")
        self.assertNotIn("edr-miss", by_target)

    # Rule 7: proxy_ingress_deployed_on_host
    def test_rule7_proxy_ingress_deployed_on_host_boundaries(self) -> None:
        graph = _align_with_rule(
            "proxy_ingress_deployed_on_host",
            _node("ing-proxy", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, deployment_kind="self_hosted_proxy", host_id="host-1"),
            _node("ing-cloud", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, deployment_kind="cloud_alb"),
            _node("host-1", NodeType.HOST, ControlLayer.HOST, "edge-1"),
        )
        self.assertEqual({e.target_id for e in graph.outgoing("ing-proxy", "p")}, {"host-1"})
        self.assertEqual(graph.outgoing("ing-cloud", "p"), [])

    # Rule 8: ingress_upstream_traffic
    def test_rule8_ingress_upstream_traffic_boundaries(self) -> None:
        # Remote IP/port + self-loop guard + non-list upstream_targets safety
        g_remote = _align_with_rule(
            "ingress_upstream_traffic",
            _node("ing", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, upstream_targets=["10.0.1.5:8080", "ing", "missing:9000"]),
            _node("ing-bad", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, upstream_targets="10.0.1.5:8080"),
            _node("host-hit", NodeType.HOST, ControlLayer.HOST, private_ip="10.0.1.5", listen_ports=[8080]),
            _node("host-wrong-port", NodeType.HOST, ControlLayer.HOST, private_ip="10.0.1.5", listen_ports=[9090]),
        )
        self.assertEqual({e.target_id for e in g_remote.outgoing("ing", "p")}, {"host-hit"})
        self.assertEqual(g_remote.outgoing("ing-bad", "p"), [])

        # Loopback resolution uses DEPLOYED_ON edges produced by prior rules in full align()
        g_loop = SecurityGraph()
        for n in (
            _node("ing-lb", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, host_id="host-a", upstream_targets=["localhost:8000"]),
            _node("host-a", NodeType.HOST, ControlLayer.HOST, "vm-a"),
            _node("ctr-a", NodeType.CONTAINER, ControlLayer.HOST, host="vm-a", ports=[8000]),
        ):
            g_loop.upsert_node(n)
        DeterministicEntityAligner().align(g_loop, project_id="p")
        allows_targets = {
            e.target_id
            for e in g_loop.outgoing("ing-lb", "p")
            if e.relation == RelationType.ALLOWS_TRAFFIC
        }
        # Container matches port 8000 and host has no explicit matching port -> only ctr-a receives traffic
        self.assertEqual(allows_targets, {"ctr-a"})

    # Rule 9: deployment_binding_stitching
    def test_rule9_deployment_binding_stitching_boundaries(self) -> None:
        binding_host_fallback = DeploymentBinding(
            binding_id="b-host",
            service="orders",
            ingress_ids=("ing-1",),
            host_ids=("host-1",),
            iam_role_id="role-1",
        )
        binding_miss = DeploymentBinding(
            binding_id="b-miss",
            service="unknown",
            host_ids=("no-such-host",),
        )
        graph = _align_with_rule(
            "deployment_binding_stitching",
            _node("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /orders", service="orders"),
            _node("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, "sqli", service="orders"),
            _node("ing-1", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/orders"),
            _node("host-1", NodeType.HOST, ControlLayer.HOST, "vm-orders"),
            _node("role-1", NodeType.IAM_ROLE, ControlLayer.CLOUD, "orders-role"),
            bindings=(binding_host_fallback, binding_miss),
        )
        self.assertIn(("ep-1", RelationType.DEPLOYED_ON, "host-1"), {(e.source_id, e.relation, e.target_id) for e in graph.outgoing("ep-1", "p")})
        self.assertIn(("sink-1", RelationType.DEPLOYED_ON, "host-1"), {(e.source_id, e.relation, e.target_id) for e in graph.outgoing("sink-1", "p")})
        # Only CODE_ENDPOINT (never CODE_SINK) gets EXPOSES from ingress
        self.assertEqual({e.target_id for e in graph.outgoing("ing-1", "p")}, {"ep-1"})
        self.assertIn(("host-1", RelationType.ASSUMES_ROLE, "role-1"), {(e.source_id, e.relation, e.target_id) for e in graph.outgoing("host-1", "p")})


class AlignmentOrdersBenchmarkGoldenTests(unittest.TestCase):
    def test_orders_benchmark_produces_exact_twelve_edges(self) -> None:
        mgr = LocalWorkspaceManager()
        ws = mgr.load_workspace(str(_ORDERS_BENCHMARK))
        graph = SecurityGraph()
        mgr.sync_sources(ws, store=graph, persist=False)
        edges = DeterministicEntityAligner().align(
            graph,
            project_id=ws.project_id,
            bindings=ws.deployment_bindings,
        )
        self.assertEqual(len(edges), 12)
        actual = sorted(
            (
                e.source_id,
                e.relation,
                e.target_id,
                e.origin,
                e.evidence[0].source,
                e.evidence[0].summary,
            )
            for e in edges
        )
        expected = sorted(
            [
                ("ing-orders", RelationType.EXPOSES, "ep:get:/api/v1/orders/export", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Ingress path_prefix='/api/v1/orders' matches endpoint path='/api/v1/orders/export'"),
                ("ing-orders", RelationType.EXPOSES, "ep:get:/api/v1/orders/profile", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Ingress path_prefix='/api/v1/orders' matches endpoint path='/api/v1/orders/profile'"),
                ("waf-orders", RelationType.PROTECTED_BY, "ing-orders", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Ingress references waf_policy_id='waf-orders'"),
                ("sink-sqli-orders", RelationType.DEPLOYED_ON, "ctr-orders", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Code artifact service='orders-api' deployed on container"),
                ("sink-diag-cmd", RelationType.DEPLOYED_ON, "ctr-diag", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Code artifact service='diag-svc' deployed on container"),
                ("ep:get:/api/v1/orders/export", RelationType.DEPLOYED_ON, "ctr-orders", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Code artifact service='orders-api' deployed on container"),
                ("ep:post:/internal/diag/run", RelationType.DEPLOYED_ON, "ctr-diag", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Code artifact service='diag-svc' deployed on container"),
                ("ctr-orders", RelationType.HAS_BASELINE, "baseline-orders-priv", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Matched container image='orders-api:1.4'"),
                ("ctr-orders", RelationType.HAS_BASELINE, "baseline-orders-imds", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Matched container image='orders-api:1.4'"),
                ("ctr-diag", RelationType.HAS_BASELINE, "baseline-diag-hardened", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Matched container image='diag-svc:1.0'"),
                ("ctr-orders", RelationType.MONITORED_BY, "edr-agent-orders", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Matched service tag for EDR agent"),
                ("ctr-diag", RelationType.MONITORED_BY, "edr-agent-diag", EdgeOrigin.DETERMINISTIC, "deterministic-aligner", "Matched service tag for EDR agent"),
            ]
        )
        self.assertEqual(actual, expected)


class AlignmentPropertyFuzzTests(unittest.TestCase):
    def _build_random_graph(self, rng: random.Random, pid: str) -> tuple[SecurityGraph, tuple[DeploymentBinding, ...]]:
        services = ("orders", "billing", "")
        scopes = ("vpc-a", "vpc-b", "")
        hosts = ("vm-1", "vm-2", "10.0.0.10", "")
        prefixes = ("/api", "/orders", "/admin", "")
        rewrites = ("/api/v1/$1", "/", "")

        graph = SecurityGraph()
        for i in range(rng.randint(8, 16)):
            svc = rng.choice(services)
            scope = rng.choice(scopes)
            host = rng.choice(hosts)
            kind = rng.choice(
                (
                    NodeType.INGRESS_ROUTE,
                    NodeType.WAF_POLICY,
                    NodeType.CODE_ENDPOINT,
                    NodeType.CODE_SINK,
                    NodeType.CONTAINER,
                    NodeType.HOST,
                    NodeType.BASELINE_CONTROL,
                    NodeType.EDR_AGENT,
                )
            )
            attrs: dict[str, object] = {"service": svc, "network_scope": scope, "host": host}
            if kind == NodeType.INGRESS_ROUTE:
                attrs["path_prefix"] = rng.choice(prefixes)
                attrs["rewrite_target"] = rng.choice(rewrites)
                attrs["waf_enabled"] = rng.choice((True, False, None))
                if rng.random() < 0.4:
                    attrs["deployment_kind"] = "self_hosted_proxy"
                if rng.random() < 0.5:
                    attrs["upstream_targets"] = rng.sample(["127.0.0.1:8080", "10.0.0.10:8080", "orders"], k=2)
            elif kind == NodeType.CODE_ENDPOINT:
                attrs["path"] = rng.choice(["/api/orders", "/orders/list", "/admin/health"])
                attrs["file"] = rng.choice(["repos/svc/orders/app.py", "other/x.py"])
            elif kind == NodeType.WAF_POLICY:
                attrs["scope_path"] = rng.choice(["/api", ""])
            elif kind == NodeType.CONTAINER:
                attrs["image"] = rng.choice(["orders:1", "billing:1", ""])
                attrs["ports"] = [8080]
                attrs["cluster"] = rng.choice(["c1", ""])
            elif kind == NodeType.HOST:
                attrs["ip"] = rng.choice(["10.0.0.10", "10.0.0.20", ""])
                attrs["ports"] = [8080]
            elif kind == NodeType.BASELINE_CONTROL:
                attrs["image"] = rng.choice(["orders:1", ""])
            elif kind == NodeType.EDR_AGENT:
                attrs["cluster"] = rng.choice(["c1", ""])
            graph.upsert_node(
                SecurityNode(
                    node_id=f"n-{i}",
                    node_type=kind,
                    layer=ControlLayer.HOST,
                    name=f"node-{i}",
                    attributes=attrs,
                    project_id=pid,
                )
            )

        bindings = (
            DeploymentBinding(
                binding_id="fuzz-b",
                service=rng.choice(["orders", ""]),
                repo_path=rng.choice(["repos/svc", ""]),
                network_scope=rng.choice(["vpc-a", ""]),
                host_ids=("n-0", "n-1"),
                ingress_ids=("n-0", "n-2"),
            ),
        )
        return graph, bindings

    def test_fixed_seed_alignment_invariants(self) -> None:
        rng = random.Random(20261203)
        aligner = DeterministicEntityAligner()
        for trial in range(30):
            pid = f"fuzz-{trial}"
            g1, bindings = self._build_random_graph(rng, pid)
            g2 = SecurityGraph()
            for node in g1.list_nodes(pid):
                g2.upsert_node(node)

            edges_1 = aligner.align(g1, project_id=pid, bindings=bindings)
            edges_2 = aligner.align(g2, project_id=pid, bindings=bindings)
            edge_sigs_1 = [(e.source_id, e.relation, e.target_id, e.origin, e.evidence[0].summary) for e in edges_1]
            edge_sigs_2 = [(e.source_id, e.relation, e.target_id, e.origin, e.evidence[0].summary) for e in edges_2]
            self.assertEqual(edge_sigs_1, edge_sigs_2)

            # Idempotency on same graph
            edges_again = aligner.align(g1, project_id=pid, bindings=bindings)
            stored_after_1 = {
                (e.source_id, e.relation, e.target_id)
                for n in g1.list_nodes(pid)
                for e in g1.outgoing(n.node_id, pid)
            }
            self.assertEqual(len(edges_again), len(edges_1))
            stored_after_2 = {
                (e.source_id, e.relation, e.target_id)
                for n in g1.list_nodes(pid)
                for e in g1.outgoing(n.node_id, pid)
            }
            self.assertEqual(stored_after_1, stored_after_2)

            connected: set[str] = set()
            for edge in edges_1:
                self.assertEqual(edge.project_id, pid)
                self.assertEqual(edge.confidence, 1.0)
                self.assertGreater(len(edge.evidence), 0)
                self.assertTrue(edge.evidence[0].source)
                self.assertTrue(edge.evidence[0].location)
                self.assertTrue(edge.evidence[0].summary)
                src = g1.get_node(edge.source_id, pid)
                tgt = g1.get_node(edge.target_id, pid)
                self.assertIsNotNone(src)
                self.assertIsNotNone(tgt)
                assert src is not None and tgt is not None
                connected.add(src.node_id)
                connected.add(tgt.node_id)

                if edge.origin == EdgeOrigin.DETERMINISTIC:
                    s_scope = str(src.attributes.get("network_scope") or "").strip().lower()
                    t_scope = str(tgt.attributes.get("network_scope") or "").strip().lower()
                    if s_scope and t_scope:
                        self.assertEqual(s_scope, t_scope)
                if edge.relation == RelationType.ALLOWS_TRAFFIC:
                    self.assertNotEqual(edge.source_id, edge.target_id)
                if edge.relation == RelationType.PROTECTED_BY:
                    self.assertIsNot(tgt.attributes.get("waf_enabled"), False)

            isolated = set(find_unaligned_nodes(g1, pid))
            self.assertEqual(isolated & connected, set())


def _node_review_batch2_correctness(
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


def _node_review_batch2_correctness_2(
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


class AlignerOverrideAndPathTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_graph_aligner_preserves_manual_override_and_path_matches_dotfiles(self) -> None:
        # Repository scoping is driven through DeploymentBinding.repo_path: only the
        # code node whose file belongs to the bound repository is aligned.
        gh_graph = _align_with_rule(
            "deployment_binding_stitching",
            _node(
                "ep-gh",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                file=".github/workflows/ci.yml",
            ),
            _node("ep-src", NodeType.CODE_ENDPOINT, ControlLayer.CODE, file="src/app.py"),
            _node("ctr-gh", NodeType.CONTAINER, ControlLayer.HOST, service="orders"),
            bindings=(
                DeploymentBinding(
                    binding_id="b-github",
                    repo_path=".github",
                    container_ids=("ctr-gh",),
                ),
            ),
        )
        self.assertEqual({e.target_id for e in gh_graph.outgoing("ep-gh", "p")}, {"ctr-gh"})
        self.assertEqual(gh_graph.outgoing("ep-src", "p"), [])
        self.assertIn("ep-src", find_unaligned_nodes(gh_graph, "p"))

        # A repository path of "." matches every repository checkout.
        root_graph = _align_with_rule(
            "deployment_binding_stitching",
            _node("ep-src", NodeType.CODE_ENDPOINT, ControlLayer.CODE, file="src/app.py"),
            _node("ctr-root", NodeType.CONTAINER, ControlLayer.HOST, service="orders"),
            bindings=(
                DeploymentBinding(
                    binding_id="b-root",
                    repo_path=".",
                    container_ids=("ctr-root",),
                ),
            ),
        )
        self.assertEqual({e.target_id for e in root_graph.outgoing("ep-src", "p")}, {"ctr-root"})

        store = SecurityGraph()
        ep = SecurityNode(
            node_id="ep-1",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /orders",
            attributes={"service": "orders"},
            project_id="proj-a",
        )
        ctr = SecurityNode(
            node_id="ctr-1",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="orders",
            attributes={"service": "orders"},
            project_id="proj-a",
        )
        store.upsert_nodes_batch([ep, ctr])
        # Refreshing a named-project node updates SecurityGraph.nodes view too
        store.upsert_node(
            SecurityNode(
                node_id="ctr-1",
                node_type=NodeType.CONTAINER,
                layer=ControlLayer.HOST,
                name="orders",
                attributes={"service": "orders", "image": "orders:v2"},
                project_id="proj-a",
            )
        )
        self.assertEqual(store.nodes["ctr-1"].attributes.get("image"), "orders:v2")

        manual = SecurityEdge(
            source_id="ep-1",
            target_id="ctr-1",
            relation=RelationType.DEPLOYED_ON,
            origin=EdgeOrigin.MANUAL_OVERRIDE,
            evidence=(Evidence("manual", "override", "pinned"),),
            project_id="proj-a",
        )
        store.upsert_edge(manual)
        DeterministicEntityAligner().align(store, project_id="proj-a")
        out_edges = [
            e
            for e in store.outgoing("ep-1", project_id="proj-a")
            if e.target_id == "ctr-1" and e.relation == RelationType.DEPLOYED_ON
        ]
        self.assertEqual(len(out_edges), 1)
        self.assertEqual(out_edges[0].origin, EdgeOrigin.MANUAL_OVERRIDE)


class DeploymentBindingScopeTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_deployment_binding_enforces_network_scope_across_all_targets(self) -> None:
        graph = SecurityGraph()
        for n in (
            _node_review_batch2_correctness("ep-staging", NodeType.CODE_ENDPOINT, ControlLayer.CODE, path="/orders", service="orders", network_scope="staging"),
            _node_review_batch2_correctness("ctr-prod", NodeType.CONTAINER, ControlLayer.HOST, service="orders", network_scope="prod"),
            _node_review_batch2_correctness("ctr-staging", NodeType.CONTAINER, ControlLayer.HOST, service="orders", network_scope="staging"),
            _node_review_batch2_correctness("host-prod", NodeType.HOST, ControlLayer.HOST, "h-prod", network_scope="prod"),
            _node_review_batch2_correctness("ing-prod", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, network_scope="prod"),
            _node_review_batch2_correctness("iam-staging", NodeType.IAM_ROLE, ControlLayer.CLOUD, network_scope="staging"),
        ):
            graph.upsert_node(n)

        binding = DeploymentBinding(
            binding_id="b-prod",
            service="orders",
            container_ids=("ctr-prod", "ctr-staging"),
            host_ids=("host-prod",),
            ingress_ids=("ing-prod",),
            iam_role_id="iam-staging",
            network_scope="prod",
        )
        edges = DeterministicEntityAligner().align(graph, project_id="p", bindings=(binding,))
        sigs = {(e.source_id, e.relation, e.target_id) for e in edges}
        self.assertIn(("ctr-prod", RelationType.DEPLOYED_ON, "host-prod"), sigs)
        self.assertNotIn(("ctr-staging", RelationType.DEPLOYED_ON, "host-prod"), sigs)
        self.assertNotIn(("ing-prod", RelationType.EXPOSES, "ep-staging"), sigs)
        self.assertNotIn(("ctr-prod", RelationType.ASSUMES_ROLE, "iam-staging"), sigs)


class LlmAlignerGuardTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_llm_aligner_guards_malformed_edges_scope_unaligned_and_authoritative_edges(self) -> None:
        class _FakeLLM:
            def __init__(self, payload: Any) -> None:
                self._payload = payload

            def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
                return {"content": json.dumps(self._payload)}

        graph = SecurityGraph()
        for n in (
            _node_review_batch2_correctness_2("ep-aligned", NodeType.CODE_ENDPOINT, ControlLayer.CODE, network_scope="prod"),
            _node_review_batch2_correctness_2("ctr-aligned", NodeType.CONTAINER, ControlLayer.HOST, network_scope="prod"),
            _node_review_batch2_correctness_2("ep-unaligned", NodeType.CODE_ENDPOINT, ControlLayer.CODE, network_scope="staging"),
            _node_review_batch2_correctness_2("host-prod", NodeType.HOST, ControlLayer.HOST, network_scope="prod"),
        ):
            graph.upsert_node(n)
        # Authoritative edge keeps ep-aligned and ctr-aligned aligned
        graph.upsert_edge(
            _edge("ep-aligned", "ctr-aligned", RelationType.DEPLOYED_ON, origin=EdgeOrigin.DETERMINISTIC, confidence=1.0)
        )

        # Non-list edges returns cleanly
        bad_out = LLMEntityAligner(_FakeLLM({"edges": "not-a-list"})).align(graph, project_id="p")  # type: ignore[arg-type]
        self.assertEqual(bad_out, [])

        # Mixed invalid edges:
        # 1) ep-aligned -> ctr-aligned: neither endpoint unaligned AND authoritative edge exists
        # 2) ep-unaligned -> host-prod: network_scope conflict (staging vs prod)
        # 3) ep-unaligned -> ctr-aligned: staging vs prod conflict
        # Also test valid: add host-staging and link ep-unaligned -> host-staging
        graph.upsert_node(_node_review_batch2_correctness_2("host-staging", NodeType.HOST, ControlLayer.HOST, network_scope="staging"))
        created = LLMEntityAligner(
            _FakeLLM(
                {
                    "edges": [
                        {
                            "source_id": "ep-aligned",
                            "target_id": "ctr-aligned",
                            "relation": "DEPLOYED_ON",
                            "confidence": 0.5,
                            "reason": "attempt overwrite deterministic",
                        },
                        {
                            "source_id": "ep-unaligned",
                            "target_id": "host-prod",
                            "relation": "DEPLOYED_ON",
                            "confidence": 0.9,
                            "reason": "cross scope",
                        },
                        {
                            "source_id": "ep-unaligned",
                            "target_id": "host-staging",
                            "relation": "DEPLOYED_ON",
                            "confidence": 0.85,
                            "reason": "same scope unaligned",
                        },
                    ]
                }
            )
        ).align(graph, project_id="p")

        self.assertEqual(len(created), 1)
        self.assertEqual((created[0].source_id, created[0].target_id), ("ep-unaligned", "host-staging"))
        det_edges = [e for e in graph.outgoing("ep-aligned", project_id="p") if e.target_id == "ctr-aligned"]
        self.assertEqual(det_edges[0].origin, EdgeOrigin.DETERMINISTIC)
        self.assertEqual(det_edges[0].confidence, 1.0)


class AlignerIpAndPathSegmentTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_aligner_private_ips_and_path_segment_boundaries(self) -> None:
        store = SecurityGraph()
        host = SecurityNode(
            "host:1",
            NodeType.HOST,
            ControlLayer.HOST,
            "app-1",
            {"private_ips": ["10.20.0.5"]},
            "p",
        )
        agent = SecurityNode(
            "edr:1", NodeType.EDR_AGENT, ControlLayer.EDR, "edr-1", {"ip": "10.20.0.5"}, "p"
        )
        waf = SecurityNode(
            "waf:1",
            NodeType.WAF_POLICY,
            ControlLayer.WAF,
            "waf-1",
            {"service": "orders", "scope_path": "/api", "mode": "block"},
            "p",
        )
        ing_other = SecurityNode(
            "ing:2",
            NodeType.INGRESS_ROUTE,
            ControlLayer.CLOUD,
            "/api2",
            {"service": "orders", "path": "/api2"},
            "p",
        )
        ing_match = SecurityNode(
            "ing:1",
            NodeType.INGRESS_ROUTE,
            ControlLayer.CLOUD,
            "/api/orders",
            {"service": "orders", "path": "/api/orders"},
            "p",
        )
        for n in (host, agent, waf, ing_other, ing_match):
            store.upsert_node(n)

        edges = DeterministicEntityAligner().align(store, project_id="p")
        pairs = {(e.source_id, e.target_id, e.relation) for e in edges}
        self.assertIn(("host:1", "edr:1", RelationType.MONITORED_BY), pairs)
        self.assertIn(("waf:1", "ing:1", RelationType.PROTECTED_BY), pairs)
        self.assertNotIn(("waf:1", "ing:2", RelationType.PROTECTED_BY), pairs)


if __name__ == "__main__":
    unittest.main()
