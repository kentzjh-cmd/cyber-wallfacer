"""Unit tests for 4-axis AssetManifest, deterministic ChangeSet, and baseline lookup."""

from __future__ import annotations

import json
from pathlib import Path

from wallfacer.graph import SecurityGraph, save_graph_snapshot
from wallfacer.models import (
    ControlLayer,
    DataSourceConfig,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.workspace import (
    ASSET_MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    build_asset_manifest,
    diff_manifests,
    find_latest_baseline_run,
    load_asset_manifest,
    save_asset_manifest,
)


def _make_workspace(tmp_path: Path) -> tuple[WorkspaceConfig, SecurityGraph]:
    repo = tmp_path / "repos" / "app"
    repo.mkdir(parents=True)
    (repo / "app.py").write_text("import requests\ndef handler():\n    return 'ok'\n", encoding="utf-8")
    (repo / "util.py").write_text("def helper():\n    return 1\n", encoding="utf-8")

    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "nginx.conf").write_text("server { listen 80; }\n", encoding="utf-8")

    ws = WorkspaceConfig(
        project_id="proj-inc",
        name="inc-test",
        root_dir=str(tmp_path),
        repo_paths=[str(repo)],
        sources=[
            DataSourceConfig(
                source_id="src-code",
                layer=ControlLayer.CODE,
                provider="local_code",
                location=str(repo),
            ),
            DataSourceConfig(
                source_id="src-cfg",
                layer=ControlLayer.CLOUD,
                provider="nginx",
                location=str(cfg_dir),
            ),
        ],
    )
    store = SecurityGraph()
    store.upsert_node(
        SecurityNode(
            node_id="waf:rule:1001",
            node_type=NodeType.WAF_RULE,
            layer=ControlLayer.WAF,
            name="Rule 1001",
            project_id=ws.project_id,
            attributes={"action": "block", "pattern": "SELECT", "collected_at": "2026-12-29T00:00:00Z"},
        )
    )
    store.upsert_node(
        SecurityNode(
            node_id="ctr:app",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="app",
            project_id=ws.project_id,
        )
    )
    store.upsert_node(
        SecurityNode(
            node_id="vuln:CVE-2024-0001",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2024-0001",
            project_id=ws.project_id,
            attributes={
                "cve_id": "CVE-2024-0001",
                "package": "requests",
                "installed_version": "2.31.0",
                "fixed_version": "2.32.0",
                "severity": "MEDIUM",
                "pkg_class": "lang-pkgs",
                "kev": False,
                "collected_at": "2026-12-29T00:00:00Z",
                "scanner_version": "0.50.0",
            },
        )
    )
    store.upsert_edge(
        SecurityEdge(
            source_id="ctr:app",
            target_id="vuln:CVE-2024-0001",
            relation=RelationType.HAS_VULNERABILITY,
            project_id=ws.project_id,
        )
    )
    return ws, store


def test_consecutive_identical_builds_have_empty_changeset(tmp_path: Path) -> None:
    ws, store = _make_workspace(tmp_path)
    m1 = build_asset_manifest(ws, store, run_id="run-1")
    m2 = build_asset_manifest(ws, store, run_id="run-2")
    cs = diff_manifests(m1, m2)
    assert cs.is_empty is True
    assert cs.base_run_id == "run-1"
    assert cs.code.is_empty
    assert cs.config.is_empty
    assert cs.rules.is_empty
    assert cs.vulnerabilities.is_empty
    assert cs.upgraded_vulns == ()


def test_four_axes_track_add_modify_remove_independently(tmp_path: Path) -> None:
    ws, store = _make_workspace(tmp_path)
    base = build_asset_manifest(ws, store, run_id="base")

    # 1. Code axis only: modify app.py, add new.py, remove util.py
    repo = tmp_path / "repos" / "app"
    (repo / "app.py").write_text("import requests\ndef handler():\n    return 'v2'\n", encoding="utf-8")
    (repo / "new.py").write_text("def extra():\n    return 2\n", encoding="utf-8")
    (repo / "util.py").unlink()
    cs_code = diff_manifests(base, build_asset_manifest(ws, store, run_id="r-code"))
    assert len(cs_code.code.added) == 1
    assert len(cs_code.code.modified) == 1
    assert len(cs_code.code.removed) == 1
    assert cs_code.config.is_empty and cs_code.rules.is_empty and cs_code.vulnerabilities.is_empty

    # Reset code and test config axis only
    ws2, store2 = _make_workspace(tmp_path / "case2")
    base2 = build_asset_manifest(ws2, store2, run_id="base2")
    cfg = tmp_path / "case2" / "configs"
    (cfg / "nginx.conf").write_text("server { listen 8080; }\n", encoding="utf-8")
    (cfg / "extra.yaml").write_text("k: v\n", encoding="utf-8")
    cs_cfg = diff_manifests(base2, build_asset_manifest(ws2, store2, run_id="r-cfg"))
    assert len(cs_cfg.config.added) == 1
    assert len(cs_cfg.config.modified) == 1
    assert cs_cfg.code.is_empty and cs_cfg.rules.is_empty and cs_cfg.vulnerabilities.is_empty

    # Rules axis only: WAF rule block -> detect_only
    base3 = build_asset_manifest(ws2, store2, run_id="base3")
    store2.upsert_node(
        SecurityNode(
            node_id="waf:rule:1001",
            node_type=NodeType.WAF_RULE,
            layer=ControlLayer.WAF,
            name="Rule 1001",
            project_id=ws2.project_id,
            attributes={"action": "detect_only", "pattern": "SELECT"},
        )
    )
    cs_rule = diff_manifests(base3, build_asset_manifest(ws2, store2, run_id="r-rule"))
    assert cs_rule.rules.modified == ("waf:rule:1001",)
    assert cs_rule.code.is_empty and cs_rule.config.is_empty and cs_rule.vulnerabilities.is_empty

    # Vulnerabilities axis only: add a CVE
    base4 = build_asset_manifest(ws2, store2, run_id="base4")
    store2.upsert_node(
        SecurityNode(
            node_id="vuln:CVE-2025-9999",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2025-9999",
            project_id=ws2.project_id,
            attributes={
                "cve_id": "CVE-2025-9999",
                "package": "openssl",
                "installed_version": "3.0.1",
                "severity": "HIGH",
            },
        )
    )
    cs_vuln = diff_manifests(base4, build_asset_manifest(ws2, store2, run_id="r-vuln"))
    assert len(cs_vuln.vulnerabilities.added) == 1
    assert cs_vuln.code.is_empty and cs_vuln.config.is_empty and cs_vuln.rules.is_empty


def test_vuln_timestamp_and_scanner_noise_do_not_trigger_diff(tmp_path: Path) -> None:
    ws, store = _make_workspace(tmp_path)
    m1 = build_asset_manifest(ws, store, run_id="r1")

    # Mutate only volatile/non-whitelisted metadata fields
    store.upsert_node(
        SecurityNode(
            node_id="vuln:CVE-2024-0001",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2024-0001",
            project_id=ws.project_id,
            attributes={
                "cve_id": "CVE-2024-0001",
                "package": "requests",
                "installed_version": "2.31.0",
                "fixed_version": "2.32.0",
                "severity": "MEDIUM",
                "pkg_class": "lang-pkgs",
                "kev": False,
                "collected_at": "2026-12-30T12:00:00Z",
                "scanner_version": "0.99.9",
                "report_generated_at": "2026-12-30T12:00:00Z",
            },
        )
    )
    m2 = build_asset_manifest(ws, store, run_id="r2")
    cs = diff_manifests(m1, m2)
    assert cs.vulnerabilities.is_empty is True
    assert cs.is_empty is True


def test_vuln_severity_and_kev_upgrades_tracked(tmp_path: Path) -> None:
    ws, store = _make_workspace(tmp_path)
    m1 = build_asset_manifest(ws, store, run_id="r1")

    store.upsert_node(
        SecurityNode(
            node_id="vuln:CVE-2024-0001",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2024-0001",
            project_id=ws.project_id,
            attributes={
                "cve_id": "CVE-2024-0001",
                "package": "requests",
                "installed_version": "2.31.0",
                "fixed_version": "2.32.0",
                "severity": "HIGH",
                "pkg_class": "lang-pkgs",
                "kev": False,
            },
        )
    )
    m2 = build_asset_manifest(ws, store, run_id="r2")
    cs_sev = diff_manifests(m1, m2)
    assert len(cs_sev.vulnerabilities.modified) == 1
    assert cs_sev.upgraded_vulns == cs_sev.vulnerabilities.modified

    store.upsert_node(
        SecurityNode(
            node_id="vuln:CVE-2024-0001",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2024-0001",
            project_id=ws.project_id,
            attributes={
                "cve_id": "CVE-2024-0001",
                "package": "requests",
                "installed_version": "2.31.0",
                "fixed_version": "2.32.0",
                "severity": "HIGH",
                "pkg_class": "lang-pkgs",
                "kev": True,
            },
        )
    )
    m3 = build_asset_manifest(ws, store, run_id="r3")
    cs_kev = diff_manifests(m2, m3)
    assert cs_kev.upgraded_vulns == cs_kev.vulnerabilities.modified


def test_manifest_roundtrip_and_schema_mismatch(tmp_path: Path) -> None:
    ws, store = _make_workspace(tmp_path)
    run_dir = tmp_path / "runs" / "run-ok"
    m = build_asset_manifest(ws, store, run_id="run-ok")
    path = save_asset_manifest(m, run_dir)
    assert path.name == ASSET_MANIFEST_FILENAME
    loaded = load_asset_manifest(run_dir)
    assert loaded is not None
    assert loaded.schema_version == MANIFEST_SCHEMA_VERSION
    assert diff_manifests(m, loaded).is_empty is True

    # Schema mismatch returns None
    bad = json.loads(path.read_text(encoding="utf-8"))
    bad["schema_version"] = 999
    path.write_text(json.dumps(bad), encoding="utf-8")
    assert load_asset_manifest(run_dir) is None


def test_find_latest_baseline_run_filters_incomplete_and_wrong_project(tmp_path: Path) -> None:
    ws, store = _make_workspace(tmp_path)
    runs_dir = tmp_path / "runs"

    def _create_run(rid: str, ts: str, term: str, proj: str, with_manifest: bool = True, with_snap: bool = True) -> None:
        rd = runs_dir / rid
        rd.mkdir(parents=True)
        (rd / "summary.json").write_text(
            json.dumps({"run_id": rid, "generated_at": ts, "termination_reason": term, "workspace": {"project_id": proj}}),
            encoding="utf-8",
        )
        if with_manifest:
            save_asset_manifest(build_asset_manifest(ws, store, run_id=rid), rd)
        if with_snap:
            save_graph_snapshot(store, rd / "graph_snapshot.json", project_id=ws.project_id)

    _create_run("r-old", "2026-12-28T00:00:00Z", "completed", ws.project_id)
    _create_run("r-good", "2026-12-29T00:00:00Z", "fsm_converged", ws.project_id)
    _create_run("r-failed", "2026-12-29T01:00:00Z", "budget_exhausted", ws.project_id)
    _create_run("r-other-proj", "2026-12-29T02:00:00Z", "completed", "other-project")
    _create_run("r-no-manifest", "2026-12-29T03:00:00Z", "completed", ws.project_id, with_manifest=False)

    assert find_latest_baseline_run(tmp_path, ws.project_id) == "r-good"
    assert find_latest_baseline_run(tmp_path, ws.project_id, exclude_run_id="r-good") == "r-old"


def test_waf_and_edr_sources_excluded_from_config_axis(tmp_path: Path) -> None:
    ws, store = _make_workspace(tmp_path)
    waf_dir = tmp_path / "waf-crs"
    waf_dir.mkdir(parents=True)
    (waf_dir / "REQUEST-901.conf").write_text("SecRule ARGS '@rx test' 'id:901001,deny'\n", encoding="utf-8")
    edr_dir = tmp_path / "edr-rules"
    edr_dir.mkdir(parents=True)
    (edr_dir / "policy.yaml").write_text("mode: block\n", encoding="utf-8")

    ws.sources.extend(
        [
            DataSourceConfig(source_id="src-waf-crs", layer=ControlLayer.WAF, provider="coraza", location=str(waf_dir)),
            DataSourceConfig(source_id="src-edr", layer=ControlLayer.EDR, provider="wazuh", location=str(edr_dir)),
        ]
    )
    manifest = build_asset_manifest(ws, store, run_id="r-excl")
    assert all("REQUEST-901.conf" not in p for p in manifest.config)
    assert all("policy.yaml" not in p for p in manifest.config)
    assert any("nginx.conf" in p for p in manifest.config)
    assert "waf:rule:1001" in manifest.rules


def test_rule_agent_enrichment_does_not_trigger_diff(tmp_path: Path) -> None:
    ws, store = _make_workspace(tmp_path)
    store.upsert_node(
        SecurityNode(
            node_id="waf-crs-policy",
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name="CRS",
            project_id=ws.project_id,
            attributes={"policy_id": "waf-crs-policy", "mode": "block", "rule_count": 10},
        )
    )
    m1 = build_asset_manifest(ws, store, run_id="r1")

    store.upsert_node(
        SecurityNode(
            node_id="waf-crs-policy",
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name="CRS",
            project_id=ws.project_id,
            attributes={
                "policy_id": "waf-crs-policy",
                "mode": "block",
                "rule_count": 10,
                "agent_reviewed": True,
                "summary": "Enriched scope-limit finding",
                "snippet": "SecRule ...",
                "residual_gaps": ["no SecRuleEngine"],
                "crs_version": "4.31.0",
                "file": "sources/waf/crs-setup.conf",
                "line": 97,
            },
        )
    )
    m2 = build_asset_manifest(ws, store, run_id="r2")
    assert diff_manifests(m1, m2).rules.is_empty is True

    store.upsert_node(
        SecurityNode(
            node_id="waf-crs-policy",
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name="CRS",
            project_id=ws.project_id,
            attributes={"policy_id": "waf-crs-policy", "mode": "detect_only", "rule_count": 10},
        )
    )
    m3 = build_asset_manifest(ws, store, run_id="r3")
    assert diff_manifests(m2, m3).rules.modified == ("waf-crs-policy",)
