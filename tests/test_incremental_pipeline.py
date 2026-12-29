"""Unit tests for ImpactRouter, ghost-node pruning, and incremental stage routing."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from wallfacer.deduction.code_audit import CodeAuditAgent
from wallfacer.deduction.cve_verifier import deduce_cve_chains
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.service.impact_router import (
    compute_impact_plan,
    expand_audit_targets_from_reachable_cves,
    is_global_config_path,
    prune_removed_assets,
)
from wallfacer.workspace import build_asset_manifest, diff_manifests


def _setup_project(tmp_path: Path) -> tuple[WorkspaceConfig, SecurityGraph]:
    repo = tmp_path / "repos" / "app"
    repo.mkdir(parents=True)
    for name, body in (
        ("a.py", "def handle_a():\n    return helper_b()\n"),
        ("b.py", "def helper_b():\n    return util_c()\n"),
        ("c.py", "def util_c():\n    return 'ok'\n"),
        ("d.py", "def unrelated_d():\n    return 1\n"),
    ):
        (repo / name).write_text(body, encoding="utf-8")

    cfg = tmp_path / "configs"
    cfg.mkdir(parents=True)
    (cfg / "route.yaml").write_text("route: /api/a\n", encoding="utf-8")
    (cfg / "nginx.conf").write_text("http { server { listen 80; } }\n", encoding="utf-8")

    ws = WorkspaceConfig(
        project_id="proj-rt",
        name="rt-test",
        root_dir=str(tmp_path),
        repo_paths=[str(repo)],
        sources=[
            DataSourceConfig(source_id="src-code", layer=ControlLayer.CODE, provider="local_code", location=str(repo)),
            DataSourceConfig(source_id="src-cfg", layer=ControlLayer.WAF, provider="coraza", location=str(cfg)),
        ],
    )
    store = SecurityGraph()
    for fname, nid in (("a.py", "ep:a"), ("b.py", "fn:b"), ("c.py", "fn:c"), ("d.py", "ep:d")):
        store.upsert_node(
            SecurityNode(
                node_id=nid,
                node_type=NodeType.CODE_ENDPOINT if nid.startswith("ep:") else NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name=nid,
                project_id=ws.project_id,
                attributes={"file": str(repo / fname), "line": 1, "vuln_type": "sqli"},
            )
        )
    store.upsert_edge(SecurityEdge(source_id="ep:a", target_id="fn:b", relation=RelationType.CALLS, project_id=ws.project_id))
    store.upsert_edge(SecurityEdge(source_id="fn:b", target_id="fn:c", relation=RelationType.CALLS, project_id=ws.project_id))
    store.upsert_node(
        SecurityNode(
            node_id="waf:rule:10",
            node_type=NodeType.WAF_RULE,
            layer=ControlLayer.WAF,
            name="WAF 10",
            project_id=ws.project_id,
            attributes={"action": "block"},
        )
    )
    store.upsert_node(
        SecurityNode(
            node_id="ctr:web",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="web",
            project_id=ws.project_id,
        )
    )
    store.upsert_node(
        SecurityNode(
            node_id="vuln:dep-unused",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2024-1111",
            project_id=ws.project_id,
            attributes={"cve_id": "CVE-2024-1111", "package": "log4j", "installed_version": "2.14.0", "severity": "CRITICAL", "pkg_class": "lang-pkgs"},
        )
    )
    store.upsert_node(
        SecurityNode(
            node_id="vuln:sys-os",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2024-2222",
            project_id=ws.project_id,
            attributes={"cve_id": "CVE-2024-2222", "package": "openssl", "installed_version": "3.0.0", "severity": "HIGH", "pkg_class": "os-pkgs"},
        )
    )
    store.upsert_edge(SecurityEdge(source_id="ctr:web", target_id="vuln:dep-unused", relation=RelationType.HAS_VULNERABILITY, project_id=ws.project_id))
    store.upsert_edge(SecurityEdge(source_id="ctr:web", target_id="vuln:sys-os", relation=RelationType.HAS_VULNERABILITY, project_id=ws.project_id))
    return ws, store


def test_noop_and_rules_only_routing(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    m_prev = build_asset_manifest(ws, store, run_id="base")
    cs_empty = diff_manifests(m_prev, build_asset_manifest(ws, store, run_id="same"))
    plan_empty = compute_impact_plan(cs_empty, store, m_prev, m_prev, project_id=ws.project_id)
    assert plan_empty.is_noop is True
    assert not plan_empty.run_config_recon and not plan_empty.run_code_audit and not plan_empty.run_deduce

    # Rules axis only: WAF block -> detect_only
    store.upsert_node(
        SecurityNode(
            node_id="waf:rule:10",
            node_type=NodeType.WAF_RULE,
            layer=ControlLayer.WAF,
            name="WAF 10",
            project_id=ws.project_id,
            attributes={"action": "detect_only"},
        )
    )
    chain = AttackChain(
        chain_id="chain:a",
        project_id=ws.project_id,
        target_node_id="ep:a",
        path_node_ids=["waf:rule:10", "ep:a"],
        gates=[ControlGate(gate_id="g1", layer=ControlLayer.WAF, stage=KillChainStage.WAF_BYPASS, node_id="waf:rule:10", description="WAF rule 10", verdict=GateVerdict.BLOCKED, evidences=[Evidence(source="waf", location="waf:10", summary="blocked")])],
    )
    m_curr = build_asset_manifest(ws, store, run_id="rule-chg")
    plan_rule = compute_impact_plan(diff_manifests(m_prev, m_curr), store, m_prev, m_curr, project_id=ws.project_id, prev_chains=[chain])
    assert plan_rule.mode == "incremental"
    assert plan_rule.run_config_recon is False
    assert plan_rule.run_code_audit is False
    assert plan_rule.run_deduce is True
    assert "chain:a" in plan_rule.reverify_chain_keys
    assert "vuln:sys-os" in plan_rule.target_cve_node_ids


def test_config_local_vs_global_escalation(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    m_prev = build_asset_manifest(ws, store, run_id="base")
    cfg = tmp_path / "configs"

    (cfg / "route.yaml").write_text("route: /api/a2\n", encoding="utf-8")
    m_local = build_asset_manifest(ws, store, run_id="local-cfg")
    plan_local = compute_impact_plan(diff_manifests(m_prev, m_local), store, m_prev, m_local, project_id=ws.project_id)
    assert plan_local.run_config_recon is True
    assert plan_local.full_recon is False
    assert plan_local.run_code_audit is False
    assert len(plan_local.recon_config_files) == 1

    (cfg / "nginx.conf").write_text("http { server { listen 8443; } }\n", encoding="utf-8")
    m_global = build_asset_manifest(ws, store, run_id="global-cfg")
    plan_global = compute_impact_plan(diff_manifests(m_local, m_global), store, m_local, m_global, project_id=ws.project_id)
    assert plan_global.full_recon is True
    assert any("nginx.conf" in r for r in plan_global.escalation_reasons)
    assert is_global_config_path("src/main/java/com/app/SecurityConfig.java") is True
    assert is_global_config_path("configs/route.yaml") is False


def test_code_change_neighbor_expansion_and_reverse_cve_resurrection(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    m_prev = build_asset_manifest(ws, store, run_id="base", cve_assessments={"vuln:dep-unused": "unreachable"})
    repo = tmp_path / "repos" / "app"
    # Modify a.py to import previously unused log4j dependency
    (repo / "a.py").write_text("import log4j\ndef handle_a():\n    return helper_b()\n", encoding="utf-8")
    m_curr = build_asset_manifest(ws, store, run_id="code-chg")
    plan = compute_impact_plan(
        diff_manifests(m_prev, m_curr),
        store,
        m_prev,
        m_curr,
        project_id=ws.project_id,
        code_roots=[repo],
    )
    assert plan.mode == "incremental"
    assert plan.run_code_audit is True
    assert plan.run_config_recon is False
    # 2-hop CALLS expansion: a.py -> b.py -> c.py, but NOT unrelated d.py
    joined = " ".join(plan.audit_target_files)
    assert "a.py" in joined and "b.py" in joined and "c.py" in joined
    assert "d.py" not in joined
    # Reverse CVE resurrection pulled unused dependency CVE back into target set
    assert "vuln:dep-unused" in plan.target_cve_node_ids


def test_remove_asset_prunes_ghost_nodes_and_dangling_edges(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    m_prev = build_asset_manifest(ws, store, run_id="base")
    (tmp_path / "repos" / "app" / "d.py").unlink()
    m_curr = build_asset_manifest(ws, store, run_id="del")
    cs = diff_manifests(m_prev, m_curr)
    plan = compute_impact_plan(cs, store, m_prev, m_curr, project_id=ws.project_id)
    assert "ep:d" in plan.prune_node_ids
    removed = prune_removed_assets(store, ws.project_id, plan.prune_node_ids)
    assert removed == 1
    assert store.get_node("ep:d", project_id=ws.project_id) is None
    assert all(e.source_id != "ep:d" and e.target_id != "ep:d" for e in store.list_edges(project_id=ws.project_id))


def test_scoped_code_audit_ignores_new_sibling_files_and_skips_unchanged(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    repo = tmp_path / "repos" / "app"
    # Insert a file that sorts BEFORE a.py alphabetically
    (repo / "00_new.py").write_text("def brand_new():\n    return 0\n", encoding="utf-8")
    agent = CodeAuditAgent(llm_client=None, workspace_root=tmp_path, allowed_roots=(repo,))
    report = agent.audit(store, project_id=ws.project_id, target_files=["00_new.py"])
    assert all("d.py" not in t and "ep:d" not in t for t in report.audited_targets)
    assert all(not t.startswith("dir:") for t in report.audited_targets)


def test_cve_verifier_target_filter_and_reachable_expansion(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    chains = deduce_cve_chains(
        store,
        project_id=ws.project_id,
        code_roots=[tmp_path / "repos" / "app"],
        min_severity="HIGH",
        target_cve_node_ids={"vuln:dep-unused"},
    )
    assert len(chains) == 1
    assert "vuln:dep-unused" in chains[0].chain_id

    expanded = expand_audit_targets_from_reachable_cves(
        [
            SimpleNamespace(
                category="dependency",
                reachability_status="reachable_in_code",
                evidences=(
                    SimpleNamespace(location="src/Main.java:12"),
                    SimpleNamespace(location="Helper.java:5"),
                    SimpleNamespace(location=":12"),
                ),
            )
        ],
        ["src/Other.java"],
    )
    assert expanded == ("Helper.java", "src/Main.java", "src/Other.java")


def test_strict_target_scope_suppresses_high_risk_dir_expansion(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    repo = tmp_path / "repos" / "app"
    # Add an uninstrumented file in the same directory as sink b.py.
    (repo / "sibling.py").write_text("def uninstrumented():\n    return 42\n", encoding="utf-8")
    agent = CodeAuditAgent(llm_client=None, workspace_root=tmp_path)
    default_rep = agent.audit(store, project_id=ws.project_id, target_files=["repos/app/b.py"], strict_target_scope=False)
    strict_rep = agent.audit(store, project_id=ws.project_id, target_files=["repos/app/b.py"], strict_target_scope=True)
    assert default_rep.target_counts["high_risk_dir"] == 1
    assert strict_rep.target_counts["high_risk_dir"] == 0


def test_high_change_ratio_and_missing_baseline_trigger_full_fallback(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    m_prev = build_asset_manifest(ws, store, run_id="base")
    assert compute_impact_plan(None, None, None, m_prev).mode == "full_fallback"

    repo = tmp_path / "repos" / "app"
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "b.py").write_text("x = 2\n", encoding="utf-8")
    m_curr = build_asset_manifest(ws, store, run_id="big-chg")
    plan = compute_impact_plan(diff_manifests(m_prev, m_curr), store, m_prev, m_curr, project_id=ws.project_id)
    assert plan.mode == "full_fallback"
    assert "code_change_ratio" in plan.fallback_reason
