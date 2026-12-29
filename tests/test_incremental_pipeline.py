"""Unit tests for ImpactRouter, ghost-node pruning, and incremental stage routing."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from wallfacer.deduction.code_audit import CodeAuditAgent
from wallfacer.deduction.cve_verifier import (
    _package_import_patterns,
    deduce_cve_chains,
    package_import_patterns,
)
from wallfacer.graph import SecurityGraph, save_graph_snapshot
from wallfacer.models import (
    AttackChain,
    ChainStatus,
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
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.service.impact_router import (
    _resolve_source_file,
    compute_impact_plan,
    execute_incremental_deduce,
    is_global_config_path,
    merge_preserved_chains,
    prepare_incremental_context,
    prune_removed_assets,
)
from wallfacer.workspace import build_asset_manifest, diff_manifests, save_asset_manifest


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
            DataSourceConfig(source_id="src-cfg", layer=ControlLayer.CLOUD, provider="nginx", location=str(cfg)),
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


def test_cve_verifier_target_filter_and_import_pattern_alias(tmp_path: Path) -> None:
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
    assert package_import_patterns is _package_import_patterns
    assert len(package_import_patterns("requests")) >= 1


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


def test_waf_rule_file_edit_skips_config_recon(tmp_path: Path) -> None:
    ws, store = _setup_project(tmp_path)
    waf_dir = tmp_path / "waf-crs"
    waf_dir.mkdir(parents=True)
    crs = waf_dir / "REQUEST-901.conf"
    crs.write_text("SecRule ARGS '@rx sqli' 'id:10,deny'\n", encoding="utf-8")
    ws.sources.append(
        DataSourceConfig(source_id="src-waf", layer=ControlLayer.WAF, provider="coraza", location=str(waf_dir))
    )
    m_prev = build_asset_manifest(ws, store, run_id="base")

    crs.write_text("SecRule ARGS '@rx sqli' 'id:10,pass'\n", encoding="utf-8")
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
    m_curr = build_asset_manifest(ws, store, run_id="waf-chg")
    cs = diff_manifests(m_prev, m_curr)
    assert cs.config.is_empty is True
    assert cs.rules.modified == ("waf:rule:10",)
    plan = compute_impact_plan(cs, store, m_prev, m_curr, project_id=ws.project_id)
    assert plan.run_config_recon is False
    assert plan.run_code_audit is False
    assert plan.run_deduce is True


def test_prepare_incremental_context_preserves_unchanged_cve_chains(tmp_path: Path) -> None:
    import json

    from wallfacer.models import ChainStatus, ExploitHypothesis
    from wallfacer.workspace.runs import serialize_chain

    ws, prev_store = _setup_project(tmp_path)
    keep_chain = AttackChain(
        chain_id=f"{ws.project_id}:vuln:sys-os:cve",
        project_id=ws.project_id,
        target_node_id="vuln:sys-os",
        path_node_ids=["ctr:web", "vuln:sys-os"],
        status=ChainStatus.MITIGATED,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="CVE:CVE-2024-2222",
            vector="System package openssl",
            entry_point="ctr:web",
            expected_indicator="CVE-2024-2222",
        ),
        gates=[
            ControlGate(
                gate_id="g-cve-os",
                layer=ControlLayer.HOST,
                description="OS package check",
                verdict=GateVerdict.BLOCKED,
                evidences=[Evidence(source="cve_verifier", location="vuln:sys-os", summary="not exposed")],
            )
        ],
    )
    retarget_chain = AttackChain(
        chain_id=f"{ws.project_id}:vuln:dep-unused:cve",
        project_id=ws.project_id,
        target_node_id="vuln:dep-unused",
        path_node_ids=["ctr:web", "vuln:dep-unused"],
    )
    prev_store.save_chain(keep_chain)
    prev_store.save_chain(retarget_chain)

    base_dir = tmp_path / "runs" / "base-run"
    base_dir.mkdir(parents=True)
    save_asset_manifest(build_asset_manifest(ws, prev_store, run_id="base-run"), base_dir)
    save_graph_snapshot(prev_store, base_dir / "graph_snapshot.json", project_id=ws.project_id)
    (base_dir / "chains.json").write_text(
        json.dumps({"run_id": "base-run", "chains": [serialize_chain(keep_chain), serialize_chain(retarget_chain)]}),
        encoding="utf-8",
    )
    (base_dir / "summary.json").write_text(
        json.dumps(
            {
                "run_id": "base-run",
                "generated_at": "2026-12-29T00:00:00Z",
                "termination_reason": "completed",
                "workspace": {"project_id": ws.project_id},
            }
        ),
        encoding="utf-8",
    )

    # Trigger single code file edit pulling in dep-unused (reverse CVE resurrection),
    # while vuln:sys-os remains completely unchanged.
    curr_store = SecurityGraph()
    for n in prev_store.list_nodes(project_id=ws.project_id):
        curr_store.upsert_node(n)
    for e in prev_store.list_edges(project_id=ws.project_id):
        curr_store.upsert_edge(e)
    (tmp_path / "repos" / "app" / "a.py").write_text(
        "import log4j\ndef handle_a():\n    return helper_b()\n",
        encoding="utf-8",
    )
    ctx = prepare_incremental_context(ws, curr_store, runs_dir=tmp_path / "runs", base_run_id="base-run")
    assert ctx.plan.mode == "incremental"
    assert ctx.plan.run_deduce is True
    assert "vuln:dep-unused" in ctx.plan.target_cve_node_ids
    preserved_by_id = {c.chain_id: c for c in ctx.preserved_cve_chains}
    assert f"{ws.project_id}:vuln:sys-os:cve" in preserved_by_id
    assert f"{ws.project_id}:vuln:dep-unused:cve" not in preserved_by_id
    kept = preserved_by_id[f"{ws.project_id}:vuln:sys-os:cve"]
    assert kept.status == ChainStatus.MITIGATED
    assert len(kept.gates) == 1 and kept.gates[0].verdict == GateVerdict.BLOCKED
    assert kept.exploit_hypothesis is not None and kept.exploit_hypothesis.vuln_type == "CVE:CVE-2024-2222"

    # Also verify pruned CVE chain is excluded
    curr_store2 = SecurityGraph()
    for n in curr_store.list_nodes(project_id=ws.project_id):
        if n.node_id != "vuln:sys-os":
            curr_store2.upsert_node(n)
    ctx2 = prepare_incremental_context(ws, curr_store2, runs_dir=tmp_path / "runs", base_run_id="base-run")
    preserved_ids2 = {c.chain_id for c in ctx2.preserved_cve_chains}
    assert f"{ws.project_id}:vuln:sys-os:cve" not in preserved_ids2


def test_preserved_stage3_chains_and_zero_noise_delta(tmp_path: Path) -> None:
    import json

    from wallfacer.service.risk_delta import compute_risk_delta
    from wallfacer.workspace.runs import serialize_chain

    ws, prev_store = _setup_project(tmp_path)
    unaffected_active = AttackChain(
        chain_id=f"{ws.project_id}:ep:d:stage3",
        project_id=ws.project_id,
        target_node_id="ep:d",
        anchor_node_id="ep:d",
        path_node_ids=["ep:d"],
        status=ChainStatus.EXPLOITABLE,
        verification_level=VerificationLevel.SANDBOX_CONFIRMED,
    )
    affected_by_code = AttackChain(
        chain_id=f"{ws.project_id}:ep:a:stage3",
        project_id=ws.project_id,
        target_node_id="ep:a",
        anchor_node_id="ep:a",
        path_node_ids=["ep:a", "fn:b"],
        status=ChainStatus.EXPLOITABLE,
        verification_level=VerificationLevel.SANDBOX_CONFIRMED,
    )
    affected_by_rule = AttackChain(
        chain_id=f"{ws.project_id}:ctr:web:rule-stage3",
        project_id=ws.project_id,
        target_node_id="ctr:web",
        anchor_node_id="ctr:web",
        path_node_ids=["ctr:web"],
        status=ChainStatus.NEEDS_SANDBOX_CHECK,
        gates=[
            ControlGate(
                gate_id="g-waf",
                layer=ControlLayer.WAF,
                description="waf gate",
                verdict=GateVerdict.BYPASSED,
                node_id="waf:rule:10",
            )
        ],
    )
    baseline_mitigated = AttackChain(
        chain_id=f"{ws.project_id}:ctr:web:mitigated-stage3",
        project_id=ws.project_id,
        target_node_id="ctr:web",
        anchor_node_id="ctr:web",
        path_node_ids=["ctr:web"],
        status=ChainStatus.MITIGATED,
        verification_level=VerificationLevel.STATIC_ANALYSIS,
    )
    all_base_chains = [unaffected_active, affected_by_code, affected_by_rule, baseline_mitigated]
    for ch in all_base_chains:
        prev_store.save_chain(ch)

    base_dir = tmp_path / "runs" / "base-s3"
    base_dir.mkdir(parents=True)
    save_asset_manifest(build_asset_manifest(ws, prev_store, run_id="base-s3"), base_dir)
    save_graph_snapshot(prev_store, base_dir / "graph_snapshot.json", project_id=ws.project_id)
    (base_dir / "chains.json").write_text(
        json.dumps({"run_id": "base-s3", "chains": [serialize_chain(c) for c in all_base_chains]}),
        encoding="utf-8",
    )

    # Modify a.py and waf:rule:10 (so unaffected_active is untouched, affected_by_code and affected_by_rule are touched).
    curr_store = SecurityGraph()
    for n in prev_store.list_nodes(project_id=ws.project_id):
        if n.node_id == "waf:rule:10":
            curr_store.upsert_node(
                SecurityNode(
                    node_id=n.node_id,
                    node_type=n.node_type,
                    layer=n.layer,
                    name=n.name,
                    project_id=n.project_id,
                    attributes={"action": "detect_only"},
                )
            )
        else:
            curr_store.upsert_node(n)
    for e in prev_store.list_edges(project_id=ws.project_id):
        curr_store.upsert_edge(e)
    (tmp_path / "repos" / "app" / "a.py").write_text("def handle_a():\n    return 'changed'\n", encoding="utf-8")

    ctx = prepare_incremental_context(ws, curr_store, runs_dir=tmp_path / "runs", base_run_id="base-s3")
    preserved_ids = {c.chain_id for c in ctx.preserved_stage3_chains}
    assert unaffected_active.chain_id in preserved_ids
    assert affected_by_code.chain_id not in preserved_ids
    assert affected_by_rule.chain_id not in preserved_ids
    assert baseline_mitigated.chain_id not in preserved_ids

    # Case 1: unaffected_active omitted by deterministic deduce -> restored into chains; RiskDelta has 0 resolved.
    curr_chains_omitted: list[AttackChain] = []
    merge_preserved_chains(curr_store, curr_chains_omitted, ctx, include_cves=False)
    assert [c.chain_id for c in curr_chains_omitted] == [unaffected_active.chain_id]
    delta_omitted = compute_risk_delta(
        {"run_id": "base-s3", "chains": [unaffected_active]},
        {"run_id": "curr-s3", "chains": curr_chains_omitted},
        ctx.change_set,
    )
    assert delta_omitted.resolved_items == ()

    # Case 2: unaffected_active downgraded to static MITIGATED -> baseline sandbox-confirmed chain restored.
    downgraded = AttackChain(
        chain_id=unaffected_active.chain_id,
        project_id=ws.project_id,
        target_node_id="ep:d",
        anchor_node_id="ep:d",
        path_node_ids=["ep:d"],
        status=ChainStatus.MITIGATED,
        verification_level=VerificationLevel.STATIC_ANALYSIS,
    )
    curr_chains_downgraded = [downgraded]
    merge_preserved_chains(curr_store, curr_chains_downgraded, ctx, include_cves=False)
    assert curr_chains_downgraded[0].status == ChainStatus.EXPLOITABLE
    assert curr_chains_downgraded[0].verification_level == VerificationLevel.SANDBOX_CONFIRMED

    # Case 3: full_recon=True clears preserved_stage3_chains.
    (tmp_path / "configs" / "nginx.conf").write_text("http { server { listen 8080; } }\n", encoding="utf-8")
    ctx_full = prepare_incremental_context(ws, curr_store, runs_dir=tmp_path / "runs", base_run_id="base-s3")
    assert ctx_full.plan.full_recon is True
    assert ctx_full.preserved_stage3_chains == ()

    # Case 4: baseline MITIGATED chain is never overwritten when newly revived.
    revived = AttackChain(
        chain_id=baseline_mitigated.chain_id,
        project_id=ws.project_id,
        target_node_id="ctr:web",
        anchor_node_id="ctr:web",
        path_node_ids=["ctr:web"],
        status=ChainStatus.NEEDS_SANDBOX_CHECK,
    )
    curr_chains_revived = [revived]
    merge_preserved_chains(curr_store, curr_chains_revived, ctx, include_cves=False)
    assert curr_chains_revived[0].status == ChainStatus.NEEDS_SANDBOX_CHECK


def test_execute_incremental_deduce_cli_and_mcp_parity(tmp_path: Path) -> None:
    import json

    from wallfacer.service.actions.verify_actions import action_run_pipeline
    from wallfacer.service.risk_delta import compute_risk_delta
    from wallfacer.workspace.chain_codec import serialize_chain

    ws, prev_store = _setup_project(tmp_path)
    s3_chain = AttackChain(
        chain_id=f"{ws.project_id}:ep:d:stage3",
        project_id=ws.project_id,
        target_node_id="ep:d",
        anchor_node_id="ep:d",
        path_node_ids=["ep:d"],
        status=ChainStatus.EXPLOITABLE,
        verification_level=VerificationLevel.SANDBOX_CONFIRMED,
    )
    prev_store.save_chain(s3_chain)

    base_dir = tmp_path / "runs" / "base-parity"
    base_dir.mkdir(parents=True)
    save_asset_manifest(build_asset_manifest(ws, prev_store, run_id="base-parity"), base_dir)
    save_graph_snapshot(prev_store, base_dir / "graph_snapshot.json", project_id=ws.project_id)
    (base_dir / "chains.json").write_text(
        json.dumps({"run_id": "base-parity", "chains": [serialize_chain(s3_chain)]}),
        encoding="utf-8",
    )

    class _FakeService:
        def deduce(self, ws_cfg: WorkspaceConfig, store: SecurityGraph, **kwargs: object) -> list[AttackChain]:
            c = AttackChain(
                chain_id=f"{ws_cfg.project_id}:ep:a:det",
                project_id=ws_cfg.project_id,
                target_node_id="ep:a",
                anchor_node_id="ep:a",
                path_node_ids=["ep:a"],
            )
            store.save_chain(c)
            return [c]

    def _clone_store() -> SecurityGraph:
        sg = SecurityGraph()
        for n in prev_store.list_nodes(project_id=ws.project_id):
            sg.upsert_node(n)
        for e in prev_store.list_edges(project_id=ws.project_id):
            sg.upsert_edge(e)
        return sg

    # Noop incremental mode returns existing store chains without invoking deduce.
    noop_store = _clone_store()
    noop_store.save_chain(s3_chain)
    noop_ctx = prepare_incremental_context(ws, noop_store, runs_dir=tmp_path / "runs", base_run_id="base-parity")
    assert noop_ctx.plan.is_noop is True

    class _FailIfCalledService:
        def deduce(self, *args: object, **kwargs: object) -> list[AttackChain]:
            raise AssertionError("deduce() must not run when inc_ctx.plan.run_deduce is False")

    noop_chains = execute_incremental_deduce(_FailIfCalledService(), ws, noop_store, inc_ctx=noop_ctx, include_cves=True)
    assert {c.chain_id for c in noop_chains} == {s3_chain.chain_id}

    # Incremental code change mode: CLI helper and MCP action_run_pipeline produce identical chain sets
    # and preserve the unaffected Stage-3 chain with zero false resolved_items.
    (tmp_path / "repos" / "app" / "a.py").write_text("def handle_a():\n    return 'v2'\n", encoding="utf-8")
    cli_store = _clone_store()
    cli_ctx = prepare_incremental_context(ws, cli_store, runs_dir=tmp_path / "runs", base_run_id="base-parity")
    cli_chains = execute_incremental_deduce(_FakeService(), ws, cli_store, inc_ctx=cli_ctx, include_cves=False)

    class _FakeManager:
        def load_workspace(self, _root: str) -> WorkspaceConfig:
            return ws

        def sync_sources(self, _ws: WorkspaceConfig, store: SecurityGraph | None = None) -> None:
            if store is not None:
                for n in prev_store.list_nodes(project_id=ws.project_id):
                    store.upsert_node(n)
                for e in prev_store.list_edges(project_id=ws.project_id):
                    store.upsert_edge(e)

    from unittest.mock import patch

    with patch("wallfacer.service.actions.verify_actions.WorkspacePipelineService") as mock_svc_cls:
        svc_inst = mock_svc_cls.return_value
        svc_inst.sync_and_align.side_effect = lambda _w, s: _FakeManager().sync_sources(_w, s)
        svc_inst.create_exploration.return_value = SimpleNamespace(total_assets=0, coverage=lambda: {})
        svc_inst.deduce.side_effect = _FakeService().deduce
        svc_inst.record_chain_lineage.return_value = None
        mcp_res = action_run_pipeline(
            SimpleNamespace(), _FakeManager(), tmp_path,
            {"incremental": True, "base_run_id": "base-parity", "include_cves": False, "include_choke_points": False},
        )
    mcp_chain_ids = {c["chain_id"] for c in mcp_res.data["chains"]}
    cli_chain_ids = {c.chain_id for c in cli_chains}
    assert cli_chain_ids == mcp_chain_ids
    assert s3_chain.chain_id in cli_chain_ids

    delta = compute_risk_delta(
        {"run_id": "base-parity", "chains": [s3_chain]},
        {"run_id": "curr-parity", "chains": cli_chains},
        cli_ctx.change_set,
    )
    assert delta.resolved_items == ()


def test_resolve_source_file_confined_to_code_roots(tmp_path: Path) -> None:
    repo = tmp_path / "repos" / "app"
    nested = repo / "sub" / "a.py"
    nested.parent.mkdir(parents=True)
    nested.write_text("import log4j\n", encoding="utf-8")

    outside = tmp_path / "outside" / "secret.py"
    outside.parent.mkdir(parents=True)
    outside.write_text("secret = 1\n", encoding="utf-8")

    # Legitimate nested workspace-relative path resolves inside code root.
    assert _resolve_source_file("repos/app/sub/a.py", [repo]) == nested.resolve()
    assert _resolve_source_file("sub/a.py", [repo]) == nested.resolve()

    # Escaping relative paths, parent traversal, host-like paths, and outside absolute paths are rejected.
    assert _resolve_source_file("outside/secret.py", [repo]) is None
    assert _resolve_source_file("../../outside/secret.py", [repo]) is None
    assert _resolve_source_file("etc/passwd", [repo]) is None
    assert _resolve_source_file(str(outside), [repo]) is None
    assert _resolve_source_file("/etc/passwd", [repo]) is None

