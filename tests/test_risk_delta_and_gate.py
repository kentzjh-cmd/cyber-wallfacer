"""Unit and integration tests for RiskDelta, incremental diff_gate, rendering, MCP, and CLI."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from wallfacer.cli.app import main as cli_main
from wallfacer.cli.mcp.state_envelope import attach_state_envelope
from wallfacer.cli.render import render_report
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.service.actions.verify_actions import action_run_pipeline
from wallfacer.service.diff_gate import evaluate_pr_gate
from wallfacer.service.risk_delta import (
    compute_risk_delta,
    finalize_incremental_run,
    load_risk_delta,
    save_risk_delta,
)
from wallfacer.workspace import ASSET_MANIFEST_FILENAME, LocalWorkspaceManager, WorkspaceStatus
from wallfacer.workspace.manifest import AxisDiff, ChangeSet


def _chain(cid: str, status: ChainStatus, *, target: str = "ep:a", file_loc: str = "app/a.py:10") -> AttackChain:
    return AttackChain(
        chain_id=cid,
        project_id="proj-rd",
        target_node_id=target,
        status=status,
        impact_level=ImpactLevel.HIGH,
        path_node_ids=["waf:1", target],
        gates=[
            ControlGate(
                gate_id="g1",
                layer=ControlLayer.CODE,
                stage=KillChainStage.INITIAL_ACCESS,
                node_id=target,
                description="test gate",
                verdict=GateVerdict.BLOCKED if status == ChainStatus.MITIGATED else GateVerdict.BYPASSED,
                evidences=[Evidence(source="test", location=file_loc, summary="ev")],
            )
        ],
    )


def _sink(nid: str, file_path: str, line: int, vuln_type: str, *, critic_verdict: str = "", receipts: list[str] | None = None, refuted: bool = False) -> SecurityNode:
    attrs: dict[str, object] = {"file": file_path, "line": line, "vuln_type": vuln_type}
    if critic_verdict:
        attrs["critic_verdict"] = critic_verdict
    if receipts:
        attrs["receipt_ids"] = receipts
    return SecurityNode(
        node_id=nid,
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name=f"sink {nid}",
        project_id="proj-rd",
        review_status=ReviewStatus.REFUTED if refuted else ReviewStatus.CONFIRMED,
        attributes=attrs,
    )


def test_compute_risk_delta_classifies_all_five_drift_types() -> None:
    cs = ChangeSet(
        base_run_id="r1",
        code=AxisDiff(added=("app/new.py",)),
        config=AxisDiff(),
        rules=AxisDiff(modified=("waf:1",)),
        vulnerabilities=AxisDiff(added=("CVE-2025-1@pkg@1.0@",)),
    )
    base_run = {
        "run_id": "r1",
        "chains": [
            _chain("c:revived", ChainStatus.MITIGATED, file_loc="app/a.py:10"),
            _chain("c:resolved", ChainStatus.EXPLOITABLE, file_loc="app/old.py:5"),
            _chain("p:vuln:CVE-2025-1:cve", ChainStatus.MITIGATED, target="vuln:CVE-2025-1"),
        ],
        "nodes": [
            _sink("sink:old-id-1", "src/Auth.java", 42, "sqli"),  # hardening_hypothesis (0.65)
            _sink("sink:removed", "src/Gone.java", 10, "xss"),
        ],
    }
    curr_run = {
        "run_id": "r2",
        "chains": [
            _chain("c:brand-new", ChainStatus.EXPLOITABLE, file_loc="app/new.py:3"),
            _chain("c:revived", ChainStatus.EXPLOITABLE, file_loc="app/a.py:10"),
            _chain("p:vuln:CVE-2025-1:cve", ChainStatus.EXPLOITABLE, target="vuln:CVE-2025-1"),
        ],
        "nodes": [
            # Different node_id at SAME canonical bucket -> aligns, no false new finding, detects tier upgrade!
            _sink("sink:new-id-999", "src/Auth.java", 43, "sqli", receipts=["rcpt-abc"]),
            _sink("sink:brand-new", "src/New.java", 12, "idor", critic_verdict="confirmed"),
        ],
    }
    delta = compute_risk_delta(base_run, curr_run, change_set=cs, skipped_summary={"code_audit_skipped": 1})
    assert [c["chain_id"] for c in delta.new_chains] == ["c:brand-new"]
    assert [c["chain_id"] for c in delta.revived_chains] == ["c:revived"]
    assert [c["chain_id"] for c in delta.newly_reachable_cves] == ["p:vuln:CVE-2025-1:cve"]
    assert [f["node_id"] for f in delta.new_findings] == ["sink:brand-new"]
    assert len(delta.tier_upgraded_findings) == 1
    assert delta.tier_upgraded_findings[0]["from_tier"] == "hardening_hypothesis"
    assert delta.tier_upgraded_findings[0]["to_tier"] == "runtime_proven"
    resolved_keys = {r["key"] for r in delta.resolved_items}
    assert "c:resolved" in resolved_keys
    assert any("Gone.java" in k for k in resolved_keys)
    assert delta.skipped_summary == {"code_audit_skipped": 1}


def test_canonical_key_alignment_avoids_cross_run_jitter() -> None:
    base_run = {"run_id": "r1", "chains": [], "nodes": [_sink("sink:alpha", "repos/docs/User.java", 101, "auth_bypass", critic_verdict="confirmed")]}
    curr_run = {"run_id": "r2", "chains": [], "nodes": [_sink("sink:beta", "User.java" if False else "docs/User.java", 102, "auth_bypass", critic_verdict="confirmed")]}
    delta = compute_risk_delta(base_run, curr_run)
    assert delta.new_findings == ()
    assert delta.tier_upgraded_findings == ()
    assert delta.resolved_items == ()
    assert delta.is_empty is True


def test_diff_gate_blocks_revived_new_cve_and_tier_upgrade_but_passes_resolved() -> None:
    resolved_only = compute_risk_delta(
        {"run_id": "r1", "chains": [_chain("c:old", ChainStatus.EXPLOITABLE)], "nodes": []},
        {"run_id": "r2", "chains": [], "nodes": []},
    )
    assert evaluate_pr_gate([], risk_delta=resolved_only).passed is True

    revived_delta = compute_risk_delta(
        {"run_id": "r1", "chains": [_chain("c:waf-blocked", ChainStatus.MITIGATED)], "nodes": []},
        {"run_id": "r2", "chains": [_chain("c:waf-blocked", ChainStatus.EXPLOITABLE)], "nodes": []},
    )
    rep = evaluate_pr_gate([], risk_delta=revived_delta)
    assert rep.passed is False
    assert any("revived_chain" in f.reasons for f in rep.new_findings)

    upgrade_delta = compute_risk_delta(
        {"run_id": "r1", "chains": [], "nodes": [_sink("s1", "src/A.java", 10, "sqli")]},
        {"run_id": "r2", "chains": [], "nodes": [_sink("s2", "src/A.java", 11, "sqli", receipts=["rcpt-1"])]},
    )
    rep_up = evaluate_pr_gate([], risk_delta=upgrade_delta)
    assert rep_up.passed is False
    assert any("tier_upgraded" in f.reasons for f in rep_up.new_findings)


def test_risk_delta_roundtrip_render_and_mcp_envelope(tmp_path: Path) -> None:
    delta = compute_risk_delta(
        {"run_id": "base-01", "chains": [_chain("c:1", ChainStatus.MITIGATED)], "nodes": []},
        {"run_id": "curr-02", "chains": [_chain("c:1", ChainStatus.EXPLOITABLE)], "nodes": []},
    )
    rd_path = save_risk_delta(delta, tmp_path)
    loaded = load_risk_delta(rd_path)
    assert loaded is not None and loaded.base_run_id == "base-01" and len(loaded.revived_chains) == 1

    st = WorkspaceStatus(project_id="proj-rd", workspace_name="demo")
    md = render_report(st, [], "markdown", risk_delta=loaded)
    assert "## Risk Delta (vs `base-01`)" in md
    assert "Revived Chain" in md and "c:1" in md

    js = json.loads(render_report(st, [], "json", risk_delta=loaded))
    assert js["risk_delta"]["base_run_id"] == "base-01"

    fake_server = SimpleNamespace(_resolve_workspace_path=lambda p: tmp_path, _pipeline_stores={})
    env = attach_state_envelope(fake_server, "wallfacer_run_pipeline", {}, {"chain_count": 1, "delta_summary": loaded.compact_summary()})
    assert env["_state"]["delta_summary"]["revived_chains"] == 1
    assert env["_state"]["delta_summary"]["base_run_id"] == "base-01"


def test_cli_full_then_noop_incremental_run(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
    ws_yaml = tmp_path / "wallfacer.yaml"
    ws_yaml.write_text(
        "name: inc-cli\nproject_id: inc-cli\nrepo_paths:\n  - repo\nsources:\n  - source_id: code1\n    layer: code\n    provider: local_code\n    location: repo\n",
        encoding="utf-8",
    )
    rc1 = cli_main(["run", "--workspace", str(tmp_path), "--save-run", "--format", "json"])
    assert rc1 == 0
    capsys.readouterr()

    runs_dir = tmp_path / "runs"
    base_runs = [p for p in runs_dir.iterdir() if p.is_dir() and (p / ASSET_MANIFEST_FILENAME).is_file()]
    assert len(base_runs) == 1
    base_id = base_runs[0].name

    rc2 = cli_main(["run", "--workspace", str(tmp_path), "--incremental", "--base-run", base_id, "--save-run", "--format", "json"])
    assert rc2 == 0
    out = json.loads(capsys.readouterr().out)
    assert out["risk_delta"]["is_empty"] is True
    assert out["risk_delta"]["base_run_id"] == base_id


def test_finalize_incremental_run_does_not_write_when_run_dir_is_none(tmp_path: Path) -> None:
    custom_runs = tmp_path / "custom-runs"
    ws = SimpleNamespace(project_id="proj-rd", root_dir=str(tmp_path), repo_paths=[], sources=[])
    store = SimpleNamespace(list_nodes=lambda project_id="": [], list_edges=lambda project_id="": [])
    finalize_incremental_run(ws, store, run_id="r-nowrite", run_dir=None, chains=[], runs_dir=custom_runs)
    assert not custom_runs.exists()


def test_mcp_incremental_code_only_change_does_not_run_full_cve_scan(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def index():\n    return 'v1'\n", encoding="utf-8")
    (repo / "b.py").write_text("def helper_b():\n    return 1\n", encoding="utf-8")
    (repo / "c.py").write_text("def helper_c():\n    return 2\n", encoding="utf-8")
    (tmp_path / "wallfacer.yaml").write_text(
        "name: inc-mcp\nproject_id: inc-mcp\nrepo_paths:\n  - repo\nsources:\n  - source_id: code1\n    layer: code\n    provider: local_code\n    location: repo\n",
        encoding="utf-8",
    )
    assert cli_main(["run", "--workspace", str(tmp_path), "--save-run", "--format", "json"]) == 0
    base_id = next(p.name for p in (tmp_path / "runs").iterdir() if p.is_dir() and (p / ASSET_MANIFEST_FILENAME).is_file())

    # Modify 1 code file only -> target_cve_node_ids is empty
    (repo / "app.py").write_text("def index():\n    return 'v2'\n", encoding="utf-8")
    cve_calls: list[object] = []

    def _spy_deduce_cves(*args, **kwargs):
        cve_calls.append(kwargs.get("target_cve_node_ids"))
        return []

    monkeypatch.setattr("wallfacer.service.actions.verify_actions.deduce_cve_chains", _spy_deduce_cves)
    res = action_run_pipeline(
        SimpleNamespace(_pipeline_stores={}),
        LocalWorkspaceManager(),
        tmp_path,
        {"incremental": True, "base_run_id": base_id, "include_cves": True},
    )
    assert res.data["impact_plan"]["mode"] == "incremental"
    assert res.data["impact_plan"]["target_cve_node_ids"] == []
    assert cve_calls == []
