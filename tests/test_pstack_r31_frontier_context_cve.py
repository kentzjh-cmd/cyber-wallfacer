"""Round 31 regression tests: Frontier, Context Compiler, CVE Verifier, and CveRuntimeVerifier."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.deduction.context_compiler import VerificationContextCompiler
from wallfacer.deduction.cve_verifier import (
    check_package_code_reachability,
    deduce_cve_chains,
)
from wallfacer.deduction.frontier import (
    FrontierFeedback,
    derive_frontier_feedback,
    rank_frontier_chains,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    Reachability,
    RelationType,
    RemediationOption,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox.runtime_cve import (
    CommandResult,
    CveRuntimeVerifier,
    _parse_proc_status,
    is_version_fixed,
)


class _ScriptedRunner:
    def __init__(
        self,
        *,
        p1: CommandResult | None = None,
        p2: CommandResult | None = None,
        p3: CommandResult | None = None,
    ) -> None:
        self.target_label = "docker:r31-test"
        self._p1 = p1 or CommandResult(("sh",), 0, "wallfacer-edr-canary\nuid=1000\n", "")
        self._p2 = p2 or CommandResult(
            ("sh",),
            0,
            "1000\nUid:\t1000\t1000\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nROOTFS_WRITABLE=false\n",
            "",
        )
        self._p3 = p3 or CommandResult(("python3",), 0, "2.28.0\n", "")
        self.calls: list[list[str]] = []

    def run(self, argv: Any, *, timeout: float = 10.0) -> CommandResult:
        cmd = [str(x) for x in argv]
        self.calls.append(cmd)
        if len(self.calls) == 1:
            return self._p1
        if len(self.calls) == 2:
            return self._p2
        return self._p3


class Round31RuntimeCveTests(unittest.TestCase):
    def test_is_version_fixed_multi_branch_and_semver_prereleases(self) -> None:
        # Multi-branch Trivy FixedVersion list
        multi = "3.2.25, 4.2.11, 5.0.3"
        self.assertFalse(is_version_fixed("4.2.1", multi))
        self.assertTrue(is_version_fixed("4.2.11", multi))
        self.assertTrue(is_version_fixed("3.2.25", multi))
        self.assertTrue(is_version_fixed("5.1.0", multi))
        self.assertFalse(is_version_fixed("2.9.0", multi))

        # SemVer / PEP 440 prereleases sort before final release
        self.assertFalse(is_version_fixed("2.0.0-rc.1", "2.0.0"))
        self.assertFalse(is_version_fixed("2.0.0-alpha.1", "2.0.0"))
        self.assertFalse(is_version_fixed("2.0.0rc1", "2.0.0"))
        self.assertFalse(is_version_fixed("2.0.0a1", "2.0.0"))
        self.assertTrue(is_version_fixed("2.0.0", "2.0.0-rc.1"))

        # Distro revisions preserve Debian/RPM ordering
        self.assertFalse(is_version_fixed("3.0.11-1~deb12u1", "3.0.11-1~deb12u2"))
        self.assertTrue(is_version_fixed("3.0.11-1~deb12u2", "3.0.11-1~deb12u2"))
        self.assertTrue(is_version_fixed("2.0.0-1", "2.0.0"))

    def test_p2_proc_mounts_read_only_and_requires_no_new_privs(self) -> None:
        self.assertIsNone(_parse_proc_status("ROOTFS_WRITABLE=unknown\n")["rootfs_writable"])
        self.assertTrue(_parse_proc_status("ROOTFS_WRITABLE=1\n")["rootfs_writable"])
        self.assertFalse(_parse_proc_status("ROOTFS_WRITABLE=0\n")["rootfs_writable"])

        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="cve:1",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.HOST,
                name="CVE-2024-1111",
                attributes={"cve_id": "CVE-2024-1111", "pkg": "requests", "pkg_type": "pip", "fixed_version": "2.31.0"},
                project_id="p",
            )
        )
        chain = AttackChain(chain_id="c1", project_id="p", target_node_id="cve:1", path_node_ids=["cve:1"])
        # Non-root + ro rootfs + NoNewPrivs: 0 -> must be BYPASSED (not BLOCKED)
        runner = _ScriptedRunner(
            p2=CommandResult(
                ("sh",),
                0,
                "1000\nUid:\t1000\t1000\nCapEff:\t0000000000000000\nNoNewPrivs:\t0\nROOTFS_WRITABLE=false\n",
                "",
            ),
        )
        verifier = CveRuntimeVerifier(runner)
        res = verifier.verify_chain(store, chain)
        self.assertEqual(res.p2_persistence_verdict, GateVerdict.BYPASSED)
        # Verify read-only /proc/self/mounts probe (no touch/rm)
        p2_script = " ".join(runner.calls[1])
        self.assertIn("/proc/self/mounts", p2_script)
        self.assertNotIn("touch ", p2_script)

    def test_p3_path_rejection_rpm_stdout_and_closure_requires_p3_for_upgrades(self) -> None:
        # Reject leading '/'
        ver, absent, cmd = CveRuntimeVerifier(_ScriptedRunner())._query_live_package_version("/tmp/evil", "npm")
        self.assertEqual((ver, absent, cmd), ("", False, None))

        # RPM writes "package foo is not installed" to stdout -> absent=True
        rpm_runner = _ScriptedRunner(
            p1=CommandResult(("rpm",), 1, "package foo is not installed\n", "")
        )
        verifier_rpm = CveRuntimeVerifier(rpm_runner)
        _, rpm_absent, _ = verifier_rpm._query_live_package_version("foo", "rpm")
        self.assertTrue(rpm_absent)

        # pip missing from default sys.path must NOT falsely report absent=True
        pip_runner = _ScriptedRunner(
            p1=CommandResult(("python3",), 1, "", "importlib.metadata.PackageNotFoundError: requests")
        )
        verifier_pip = CveRuntimeVerifier(pip_runner)
        _, pip_absent, _ = verifier_pip._query_live_package_version("requests", "pip")
        self.assertFalse(pip_absent)

        # verify_closure for dependency_upgrade must reject closed=True when P3 is BYPASSED even if P1+P2 BLOCKED
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="cve:upg",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.HOST,
                name="CVE-2024-2222",
                attributes={"cve_id": "CVE-2024-2222", "pkg": "requests", "pkg_type": "pip", "fixed_version": "2.31.0"},
                project_id="p",
            )
        )
        chain = AttackChain(
            chain_id="c-upg",
            project_id="p",
            target_node_id="cve:upg",
            path_node_ids=["cve:upg"],
            reachability=Reachability.NO_ROUTE,
        )
        runner_p1p2_blocked = _ScriptedRunner(
            p1=CommandResult(("sh",), 126, "", "sh: Operation not permitted"),
            p2=CommandResult(
                ("sh",),
                0,
                "1000\nUid:\t1000\t1000\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nROOTFS_WRITABLE=false\n",
                "",
            ),
            p3=CommandResult(("python3",), 0, "2.28.0\n", ""),
        )
        rem = RemediationOption(
            layer=ControlLayer.CODE,
            action_type="dependency_upgrade",
            title="Upgrade requests",
            estimated_cost="low",
        )
        proof = CveRuntimeVerifier(runner_p1p2_blocked).verify_closure(store, chain, rem)
        self.assertFalse(proof.closed)
        # NO_ROUTE chain must not become EXPLOITABLE
        self.assertNotEqual(chain.status, ChainStatus.EXPLOITABLE)

        # Static-only P3 BLOCKED must NOT cause verify_chain to emit MITIGATED
        static_p3_chain = AttackChain(
            chain_id="c-static-p3",
            project_id="p",
            target_node_id="cve:upg",
            path_node_ids=["cve:upg"],
            gates=[
                ControlGate(
                    gate_id="gate-cve-precondition",
                    layer=ControlLayer.HOST,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    description="static block",
                    verdict=GateVerdict.BLOCKED,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                    evidences=[Evidence("s", "l", "static")],
                )
            ],
        )
        runner_p3_unknown = _ScriptedRunner(p3=CommandResult(("python3",), 1, "", "boom"))
        res_static = CveRuntimeVerifier(runner_p3_unknown).verify_chain(store, static_p3_chain)
        self.assertNotEqual(res_static.chain_status, ChainStatus.MITIGATED)


class Round31FrontierTests(unittest.TestCase):
    def test_refuted_targets_closed_chains_no_route_and_perimeter_unlock_guard(self) -> None:
        g = SecurityGraph()
        pid = "r31-f"
        g.upsert_node(SecurityNode(node_id="net:public", node_type=NodeType.NETWORK_ENTRY, layer=ControlLayer.CLOUD, name="public", project_id=pid))
        g.upsert_node(SecurityNode(node_id="ep:open", node_type=NodeType.CODE_ENDPOINT, layer=ControlLayer.CODE, name="/open", project_id=pid))
        g.upsert_node(SecurityNode(node_id="ep:other", node_type=NodeType.CODE_ENDPOINT, layer=ControlLayer.CODE, name="/other", project_id=pid))
        g.upsert_node(
            SecurityNode(
                node_id="sink:refuted",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="fp",
                review_status=ReviewStatus.REFUTED,
                project_id=pid,
            )
        )
        g.upsert_node(SecurityNode(node_id="sink:ok", node_type=NodeType.CODE_SINK, layer=ControlLayer.CODE, name="sqli", project_id=pid))
        g.upsert_node(SecurityNode(node_id="sink:other", node_type=NodeType.CODE_SINK, layer=ControlLayer.CODE, name="xss", project_id=pid))

        c_refuted = AttackChain(chain_id="c:refuted", project_id=pid, target_node_id="sink:refuted", path_node_ids=["net:public", "ep:open", "sink:refuted"])
        c_closed = AttackChain(
            chain_id="c:closed",
            project_id=pid,
            target_node_id="sink:ok",
            path_node_ids=["net:public", "ep:open", "sink:ok"],
        )
        c_closed.mark_closed([Evidence("closure", "test", "verified closed")])
        c_noroute = AttackChain(
            chain_id="c:noroute:no-route",
            project_id=pid,
            target_node_id="sink:ok",
            path_node_ids=[],
            reachability=Reachability.NO_ROUTE,
            exploit_hypothesis=ExploitHypothesis(vuln_type="RCE", vector="x", entry_point="/x"),
        )
        c_bypassed = AttackChain(
            chain_id="c:bypassed",
            project_id=pid,
            target_node_id="sink:ok",
            path_node_ids=["net:public", "ep:open", "sink:ok"],
            gates=[
                ControlGate(
                    gate_id="g1",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="bypassed",
                    verdict=GateVerdict.BYPASSED,
                    verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                )
            ],
        )
        c_unrelated = AttackChain(
            chain_id="c:unrelated",
            project_id=pid,
            target_node_id="sink:other",
            path_node_ids=["net:public", "ep:other", "sink:other"],
        )

        # CLOSED excluded even when store=None / custom feedback supplied
        ranked_no_store = rank_frontier_chains([c_closed, c_unrelated], store=None, feedback=FrontierFeedback())
        self.assertEqual([r.chain.chain_id for r in ranked_no_store], ["c:unrelated"])

        # Refuted target excluded; perimeter net:public must NOT unlock unrelated chain; NO_ROUTE penalized
        fb = derive_frontier_feedback(g, pid, [c_refuted, c_closed, c_noroute, c_bypassed, c_unrelated])
        self.assertNotIn("net:public", fb.unlocked_node_ids)
        self.assertIn("ep:open", fb.unlocked_node_ids)
        self.assertIn("c:refuted", fb.exhausted_chain_ids)

        ranked = rank_frontier_chains([c_refuted, c_closed, c_noroute, c_bypassed, c_unrelated], g, project_id=pid, feedback=fb)
        ids = [r.chain.chain_id for r in ranked]
        self.assertNotIn("c:refuted", ids)
        self.assertNotIn("c:closed", ids)
        self.assertEqual(ids[-1], "c:noroute:no-route")
        nr_cand = next(r for r in ranked if r.chain.chain_id == "c:noroute:no-route")
        self.assertEqual(nr_cand.impact, 0.45)
        self.assertIn("no_route", nr_cand.resistance_tags)
        unrel_cand = next(r for r in ranked if r.chain.chain_id == "c:unrelated")
        self.assertNotIn("unlocked_by_foothold", unrel_cand.resistance_tags)


class Round31ContextCompilerAndCveVerifierTests(unittest.TestCase):
    def test_corridor_chain_binds_code_sink_instead_of_crown_jewel(self) -> None:
        g = SecurityGraph()
        pid = "r31-cc"
        g.upsert_node(SecurityNode(node_id="ep:1", node_type=NodeType.CODE_ENDPOINT, layer=ControlLayer.CODE, name="GET /search", attributes={"path": "/search", "methods": ["GET"]}, project_id=pid))
        g.upsert_node(
            SecurityNode(
                node_id="sink:sqli",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="raw_sql",
                attributes={"file": "app/search.py", "line": 42, "vuln_type": "SQLi", "detector": "semgrep"},
                project_id=pid,
            )
        )
        g.upsert_node(SecurityNode(node_id="db:orders", node_type=NodeType.CROWN_JEWEL, layer=ControlLayer.CLOUD, name="orders-db", project_id=pid))
        chain = AttackChain(
            chain_id="corridor:1",
            project_id=pid,
            target_node_id="db:orders",
            anchor_node_id="db:orders",
            path_node_ids=["ep:1", "sink:sqli", "db:orders"],
        )
        ctx = VerificationContextCompiler().compile(g, chain, project_id=pid)
        self.assertEqual(ctx.sink.file, "app/search.py")
        self.assertEqual(ctx.sink.line, 42)
        self.assertEqual(ctx.sink.detector, "semgrep")

    def test_cve_verifier_case_alias_relative_skip_and_no_static_edr_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Parent dir named "build" must NOT cause relative _SKIP_DIRS check to skip everything
            repo = Path(tmp) / "build" / "myrepo"
            repo.mkdir(parents=True)
            (repo / "app.py").write_text("import jinja2\nimport yaml\n", encoding="utf-8")
            (repo / "main.go").write_text('package main\nvar k = "session"\n', encoding="utf-8")

            found_jinja, _ = check_package_code_reachability("Jinja2", [repo])
            self.assertTrue(found_jinja)
            found_yaml, _ = check_package_code_reachability("PyYAML", [repo])
            self.assertTrue(found_yaml)
            found_os, _ = check_package_code_reachability("os", [repo])
            self.assertFalse(found_os)

        # Static EDR block policy alone must NOT prune an exposed root CVE to MITIGATED;
        # refuted CVE nodes must be skipped.
        g = SecurityGraph()
        pid = "r31-cve"
        wl = SecurityNode(node_id="ctr:1", node_type=NodeType.CONTAINER, layer=ControlLayer.HOST, name="web", project_id=pid)
        net = SecurityNode(node_id="net:1", node_type=NodeType.NETWORK_ENTRY, layer=ControlLayer.CLOUD, name="public", project_id=pid)
        edr = SecurityNode(node_id="edr:1", node_type=NodeType.EDR_POLICY, layer=ControlLayer.EDR, name="block-pol", attributes={"policy_mode": "block"}, project_id=pid)
        cve_active = SecurityNode(
            node_id="cve:active",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2024-7777",
            attributes={"cve_id": "CVE-2024-7777", "pkg": "openssl", "severity": "CRITICAL", "pkg_class": "os-pkgs"},
            project_id=pid,
        )
        cve_refuted = SecurityNode(
            node_id="cve:refuted",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2024-8888",
            review_status=ReviewStatus.REFUTED,
            attributes={"cve_id": "CVE-2024-8888", "pkg": "curl", "severity": "CRITICAL", "pkg_class": "os-pkgs"},
            project_id=pid,
        )
        for n in (wl, net, edr, cve_active, cve_refuted):
            g.upsert_node(n)
        g.upsert_edge(SecurityEdge(source_id="net:1", target_id="ctr:1", relation=RelationType.EXPOSES, project_id=pid))
        g.upsert_edge(SecurityEdge(source_id="ctr:1", target_id="edr:1", relation=RelationType.MONITORED_BY, project_id=pid))
        g.upsert_edge(SecurityEdge(source_id="ctr:1", target_id="cve:active", relation=RelationType.HAS_VULNERABILITY, project_id=pid))
        g.upsert_edge(SecurityEdge(source_id="ctr:1", target_id="cve:refuted", relation=RelationType.HAS_VULNERABILITY, project_id=pid))

        chains = deduce_cve_chains(g, project_id=pid)
        self.assertEqual([c.target_node_id for c in chains], ["cve:active"])
        self.assertEqual(chains[0].status, ChainStatus.NEEDS_SANDBOX_CHECK)
        p1 = next(gt for gt in chains[0].gates if gt.gate_id == "gate-p1-edr")
        self.assertEqual(p1.verdict, GateVerdict.PARTIAL)


if __name__ == "__main__":
    unittest.main()
