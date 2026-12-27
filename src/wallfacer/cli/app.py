"""Modular CLI entrypoint parsing arguments and dispatching to domain command handlers."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from wallfacer.cli.commands import (
    _close_chains,
    _pull_live_source,
    _verify_chains,
    handle_auth_matrix,
    handle_binding,
    handle_discover,
    handle_doctor,
    handle_gaps,
    handle_gate,
    handle_graph,
    handle_lab,
    handle_mcp,
    handle_onboard,
    handle_pipeline,
    handle_serve,
    handle_skill,
    handle_source,
    handle_workspace,
)
from wallfacer.models import ConnectorMode, ControlLayer
from wallfacer.observability import configure_logging_from_env
from wallfacer.service import merge_unique_edges
from wallfacer.workspace import LocalWorkspaceManager

_merge_unique_edges = merge_unique_edges


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wallfacer",
        description="Cyber Wallfacer (面壁者) blue-team Kill Chain reverse-deduction CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # workspace
    ws_parser = sub.add_parser("workspace", help="Manage project workspaces")
    ws_sub = ws_parser.add_subparsers(dest="subcommand", required=True)

    ws_init = ws_sub.add_parser("init", help="Initialize a new project workspace")
    ws_init.add_argument("dir", help="Target workspace directory")
    ws_init.add_argument("--name", default=None, help="Human-readable project name (optional with --auto)")
    ws_init.add_argument("--project-id", default=None, help="Unique project namespace ID (optional with --auto)")
    ws_init.add_argument(
        "--auto",
        action="store_true",
        help="Auto-discover local code repos, SAST SARIF, WAF rules, baselines, and snapshots",
    )
    ws_init.add_argument("--waf-url", default="", help="Optional WAF ingress base URL for live verification")
    ws_init.add_argument("--target-url", default="", help="Optional direct target base URL for live verification")
    ws_init.add_argument("--waf-host-header", default="", help="Optional Host header routed through WAF")
    ws_init.add_argument("--edr-url", default="", help="Optional read-only Wazuh manager API base URL")
    ws_init.add_argument("--edr-indexer-url", default="", help="Optional read-only Wazuh indexer URL")

    ws_status = ws_sub.add_parser("status", help="Inspect workspace health and graph summary")
    ws_status.add_argument("--workspace", required=True, help="Path to workspace directory")
    ws_status.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    ws_reset = ws_sub.add_parser("reset", help="Clear persisted graph nodes and chains for workspace")
    ws_reset.add_argument("--workspace", required=True, help="Path to workspace directory")
    ws_reset.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    # graph
    graph_parser = sub.add_parser("graph", help="Inspect persistent Neo4j graph store")
    graph_sub = graph_parser.add_subparsers(dest="subcommand", required=True)

    graph_check = graph_sub.add_parser("check", help="Verify Neo4j Bolt connectivity and schema constraints")
    graph_check.add_argument(
        "--workspace",
        default=None,
        help="Optional workspace directory to inspect project stats and .env.local",
    )

    # source
    src_parser = sub.add_parser("source", help="Manage 5-layer workspace data sources")
    src_sub = src_parser.add_subparsers(dest="subcommand", required=True)

    src_add = src_sub.add_parser("add", help="Register or update a data source")
    src_add.add_argument("--workspace", required=True)
    src_add.add_argument("--id", required=True, dest="source_id")
    src_add.add_argument("--layer", required=True, choices=[layer.value for layer in ControlLayer])
    src_add.add_argument("--provider", required=True)
    src_add.add_argument("--location", required=True)
    src_add.add_argument(
        "--mode",
        choices=[m.value for m in ConnectorMode],
        default=ConnectorMode.OFFLINE_SNAPSHOT.value,
    )

    src_check = src_sub.add_parser("check", help="Validate connectivity or snapshot readability")
    src_check.add_argument("--workspace", required=True)

    src_sync = src_sub.add_parser("sync", help="Collect snapshots and sync into graph store")
    src_sync.add_argument("--workspace", required=True)
    src_sync.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    src_pull = src_sub.add_parser(
        "pull",
        help="Pull fresh snapshots from live control planes (SafeLine, Wazuh)",
    )
    src_pull.add_argument("--workspace", required=True)
    src_pull.add_argument("--source", default=None, help="Optional source_id filter")

    src_cat = src_sub.add_parser("catalog", help="List supported multi-provider connectors & required inputs")
    src_cat.add_argument("--layer", choices=[layer.value for layer in ControlLayer], default=None)

    # binding
    bind_parser = sub.add_parser("binding", help="Manage declarative code-to-cloud deployment bindings")
    bind_sub = bind_parser.add_subparsers(dest="subcommand", required=True)

    bind_add = bind_sub.add_parser("add", help="Register or update a DeploymentBinding in wallfacer.yaml")
    bind_add.add_argument("--workspace", required=True)
    bind_add.add_argument("--id", required=True, dest="binding_id")
    bind_add.add_argument("--service", default="")
    bind_add.add_argument("--repo-path", default="")
    bind_add.add_argument("--network-scope", default="")
    bind_add.add_argument("--deployment-kind", default="")
    bind_add.add_argument("--ingress-id", action="append", default=[], dest="ingress_ids")
    bind_add.add_argument("--proxy-host", default="")
    bind_add.add_argument("--container-id", action="append", default=[], dest="container_ids")
    bind_add.add_argument("--host-id", action="append", default=[], dest="host_ids")
    bind_add.add_argument("--image", default="")
    bind_add.add_argument("--cluster", default="")
    bind_add.add_argument("--namespace", default="")
    bind_add.add_argument("--iam-role-id", default="")
    bind_add.add_argument("--notes", default="")

    bind_list = bind_sub.add_parser("list", help="List deployment bindings configured in wallfacer.yaml")
    bind_list.add_argument("--workspace", required=True)

    # align
    align_p = sub.add_parser("align", help="Run cross-layer entity alignment and optional ConfigReconAgent")
    align_p.add_argument("--workspace", required=True)
    align_p.add_argument(
        "--target-file",
        action="append",
        default=[],
        dest="target_files",
        help="Optional relative config/IaC file path to scope recon (repeatable)",
    )
    align_p.add_argument("--use-llm", action="store_true", help="Augment alignment with ConfigReconAgent")
    align_p.add_argument(
        "--fast-align",
        action="store_true",
        help="Use single-turn LLMEntityAligner fast path instead of multi-turn ConfigReconAgent",
    )
    align_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    align_p.add_argument("--no-record-run", action="store_true", help="Disable automatic progress & history persistence under runs/")
    align_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    align_p.add_argument("--format", choices=("json", "text", "markdown"), default="json")
    align_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    # audit
    aud_p = sub.add_parser("audit", help="Run static AST and optional local-agent code audit")
    aud_p.add_argument("--workspace", required=True)
    aud_p.add_argument(
        "--target-file",
        action="append",
        default=[],
        dest="target_files",
        help="Optional relative source file path to scope audit (repeatable)",
    )
    aud_p.add_argument("--use-llm", action="store_true", help="Use CodeAuditAgent with AgentHarness")
    aud_p.add_argument(
        "--resume-run",
        default=None,
        dest="resume_run",
        help="Resume the exploration lineage of a previous run id (open hints continue, refuted intents are skipped only when asset fingerprints are unchanged)",
    )
    aud_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    aud_p.add_argument("--no-record-run", action="store_true", help="Disable automatic progress & history persistence under runs/")
    aud_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    aud_p.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    aud_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    # deduce
    ded_p = sub.add_parser("deduce", help="Run Wallbreaker P1->P2->P3 reverse deduction")
    ded_p.add_argument("--workspace", required=True)
    ded_p.add_argument("--target", default=None, help="Optional anchor node_id (CODE_SINK, HOST, CONTAINER, IAM_ROLE, or CROWN_JEWEL)")
    ded_p.add_argument(
        "--assume-breach",
        default=None,
        dest="assume_breach",
        help="Assume initial compromise at any declared node_id and trace post-compromise P1/P2 impact",
    )
    ded_p.add_argument(
        "--include-crown-jewels",
        action="store_true",
        help="Also run Crown-Jewel reverse deduction to enumerate sinkless config/IAM access paths",
    )
    ded_p.add_argument(
        "--use-llm",
        action="store_true",
        help="Verify uncertain chains with single-agent WallbreakerAgentEngine + AsyncProbeDispatcher",
    )
    ded_p.add_argument(
        "--collaborate",
        action="store_true",
        help="Use async dual-agent blackboard collaboration (ThreatStrategistAgent <-> VerificationExecutorAgent)",
    )
    ded_p.add_argument("--max-rounds", type=int, default=3, help="Max Strategist-Verifier rounds per gate")
    ded_p.add_argument("--max-concurrency", type=int, default=4, help="Max concurrent sandbox verifications")
    ded_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    ded_p.add_argument("--no-record-run", action="store_true", help="Disable automatic progress & history persistence under runs/")
    ded_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    ded_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    ded_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    ded_p.add_argument(
        "--sandbox",
        choices=("local_rule", "twin", "live"),
        default=None,
        help="Verification backend; defaults to the workspace manifest setting",
    )
    ded_p.add_argument(
        "--allow-synthesis",
        action="store_true",
        default=None,
        help="Allow dynamic probe synthesis when no static probe profile entry matches",
    )

    # verify
    ver_p = sub.add_parser("verify", help="Verify exploitable candidates in local rule sandbox")
    ver_p.add_argument("--workspace", required=True)
    ver_p.add_argument("--chain", default=None, help="Optional chain_id filter")
    ver_p.add_argument("--use-llm", action="store_true", help="Enable LLM ThreatStrategistAgent when --collaborate is set")
    ver_p.add_argument(
        "--collaborate",
        action="store_true",
        help="Use async dual-agent blackboard collaboration for sandbox verification",
    )
    ver_p.add_argument("--max-rounds", type=int, default=3, help="Max Strategist-Verifier rounds per gate")
    ver_p.add_argument("--max-concurrency", type=int, default=4, help="Max concurrent sandbox verifications")
    ver_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    ver_p.add_argument("--no-record-run", action="store_true", help="Disable automatic progress & history persistence under runs/")
    ver_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    ver_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    ver_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    ver_p.add_argument(
        "--sandbox",
        choices=("local_rule", "twin", "live"),
        default=None,
        help="Verification backend; defaults to the workspace manifest setting",
    )
    ver_p.add_argument(
        "--allow-synthesis",
        action="store_true",
        default=None,
        help="Allow dynamic probe synthesis when no static probe profile entry matches",
    )

    # close
    cls_p = sub.add_parser("close", help="Plan minimal-cost patches and run proof-of-closure")
    cls_p.add_argument("--workspace", required=True)
    cls_p.add_argument("--chain", default=None, help="Optional chain_id filter")
    cls_p.add_argument("--apply-sandbox", action="store_true", help="Verify closure inside sandbox")
    cls_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    cls_p.add_argument("--no-record-run", action="store_true", help="Disable automatic progress & history persistence under runs/")
    cls_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    cls_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    cls_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    cls_p.add_argument(
        "--sandbox",
        choices=("local_rule", "twin", "live"),
        default=None,
        help="Verification backend; defaults to the workspace manifest setting",
    )

    # run
    run_p = sub.add_parser("run", help="Sync, align, and deduce all sinks end-to-end")
    run_p.add_argument("--workspace", required=True)
    run_p.add_argument("--target", default=None, help="Optional anchor node_id (CODE_SINK, HOST, CONTAINER, IAM_ROLE, or CROWN_JEWEL)")
    run_p.add_argument(
        "--assume-breach",
        default=None,
        dest="assume_breach",
        help="Assume initial compromise at any declared node_id and trace post-compromise P1/P2 impact",
    )
    run_p.add_argument(
        "--include-crown-jewels",
        action="store_true",
        help="Also run Crown-Jewel reverse deduction to enumerate sinkless config/IAM access paths",
    )
    run_p.add_argument(
        "--include-cves",
        action="store_true",
        dest="include_cves",
        help="Also deduce reachable host/component CVE attack chains from baseline snapshots",
    )
    run_p.add_argument(
        "--min-cve-severity",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        dest="min_cve_severity",
        help="Minimum CVE severity when --include-cves is set (default: HIGH)",
    )
    run_p.add_argument("--verify", action="store_true", help="Run sandbox verification after deduction")
    run_p.add_argument("--close", action="store_true", help="Plan and verify minimal-cost closure")
    run_p.add_argument(
        "--audit-code",
        action="store_true",
        help="Run CodeAuditAgent after config recon/alignment and before deduction",
    )
    run_p.add_argument(
        "--recon-config",
        action="store_true",
        help="Run ConfigReconAgent multi-turn config reconnaissance before deduction",
    )
    run_p.add_argument(
        "--fast-align",
        action="store_true",
        help="Use single-turn LLMEntityAligner fast path when --use-llm is set without --recon-config",
    )
    run_p.add_argument(
        "--use-llm",
        action="store_true",
        help="Use ConfigReconAgent and single-agent WallbreakerAgentEngine",
    )
    run_p.add_argument(
        "--collaborate",
        action="store_true",
        help="Use async dual-agent blackboard collaboration (ThreatStrategistAgent <-> VerificationExecutorAgent)",
    )
    run_p.add_argument(
        "--resume-run",
        default=None,
        dest="resume_run",
        help="Resume the exploration lineage of a previous run id (open hints continue, refuted intents are skipped only when asset fingerprints are unchanged)",
    )
    run_p.add_argument("--max-rounds", type=int, default=3, help="Max Strategist-Verifier rounds per gate")
    run_p.add_argument("--max-concurrency", type=int, default=4, help="Max concurrent sandbox verifications")
    run_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    run_p.add_argument("--no-record-run", action="store_true", help="Disable automatic progress & history persistence under runs/")
    run_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    run_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    run_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    run_p.add_argument(
        "--sandbox",
        choices=("local_rule", "twin", "live"),
        default=None,
        help="Verification backend; defaults to the workspace manifest setting",
    )
    run_p.add_argument(
        "--allow-synthesis",
        action="store_true",
        default=None,
        help="Allow dynamic probe synthesis when no static probe profile entry matches",
    )

    # lab
    lab_p = sub.add_parser(
        "lab",
        help="Build and operate the templated sandbox verification environment",
    )
    lab_sub = lab_p.add_subparsers(dest="subcommand", required=True)
    lab_init = lab_sub.add_parser(
        "init",
        help="Scaffold a project-local verification environment document",
    )
    lab_init.add_argument("--workspace", required=True, help="Workspace directory")
    lab_init.add_argument(
        "--template",
        default="",
        help="Template to seed from (defaults to the built-in KVM/Node template)",
    )
    lab_init.add_argument("--force", action="store_true", help="Overwrite an existing document")
    for name, help_text in (
        ("render", "Render the build artifacts of the environment"),
        ("build", "Materialise the target disk, seed image and source CD"),
        ("up", "Start the components and boot the verification target"),
        ("down", "Stop the verification target and the components"),
        ("status", "Show the state of the verification environment"),
        ("destroy", "Stop everything and remove the generated state"),
    ):
        lab_cmd = lab_sub.add_parser(name, help=help_text)
        lab_cmd.add_argument("--workspace", required=True, help="Workspace directory")
        lab_cmd.add_argument(
            "--state-dir",
            default="",
            help="Directory holding the generated state (default <workspace>/.lab)",
        )
        if name == "up":
            lab_cmd.add_argument(
                "--no-wait",
                action="store_true",
                help="Do not wait for SSH and the target health endpoint",
            )
        if name in ("render", "build"):
            lab_cmd.add_argument(
                "--json", action="store_true", help="Emit machine readable output"
            )

    # gaps
    gaps_p = sub.add_parser(
        "gaps",
        help="Emit structured blue-team visibility, verification, and closure gaps",
    )
    gaps_p.add_argument("--workspace", required=True, help="Path to workspace directory")
    gaps_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    gaps_p.add_argument("--no-sync", action="store_true", help="Skip syncing sources before analyzing gaps")
    gaps_p.add_argument("--json", action="store_true", help="Emit versioned JSON output")
    gaps_p.add_argument("--format", choices=("json", "text"), default="json")

    # discover
    disc_p = sub.add_parser(
        "discover",
        help="Auto-discover workspace sources (dry-run preview by default; pass --write to persist)",
    )
    disc_p.add_argument("dir", help="Target directory to inspect")
    disc_p.add_argument("--dry-run", action="store_true", help="Preview discovered sources without writing wallfacer.yaml (default)")
    disc_p.add_argument("--write", action="store_true", help="Persist discovered sources to wallfacer.yaml")
    disc_p.add_argument("--project-id", default="", help="Optional project_id override")
    disc_p.add_argument("--name", default="", help="Optional workspace name override")
    disc_p.add_argument("--waf-url", default="", help="Optional WAF ingress URL")
    disc_p.add_argument("--target-url", default="", help="Optional direct target URL")
    disc_p.add_argument("--waf-host-header", default="", help="Optional Host header routed through WAF")
    disc_p.add_argument("--edr-url", default="", help="Optional read-only Wazuh manager URL")
    disc_p.add_argument("--edr-indexer-url", default="", help="Optional read-only Wazuh indexer URL")
    disc_p.add_argument("--json", action="store_true", help="Emit JSON output")
    disc_p.add_argument("--format", choices=("text", "json"), default="text")

    # onboard (N2-1 no-Docker guided onboarding)
    onb_p = sub.add_parser(
        "onboard",
        help="No-Docker guided onboarding: unmodified repo or non-code IaC/K8s/Trivy dir -> ranked report",
    )
    onb_p.add_argument("dir", help="Target directory (code repo or IaC/K8s/Trivy snapshot dir)")
    onb_p.add_argument("--project-id", default="", help="Optional project_id override")
    onb_p.add_argument("--name", default="", help="Optional workspace name override")
    onb_p.add_argument(
        "--write",
        action="store_true",
        help="Persist discovered wallfacer.yaml (default: dry-run, nothing written)",
    )
    onb_p.add_argument(
        "--sandbox",
        default="local_rule",
        help="Verification sandbox tier to record (default: local_rule, no Docker)",
    )
    onb_p.add_argument(
        "--no-crown-jewels",
        action="store_true",
        dest="no_crown_jewels",
        help="Skip Crown-Jewel reverse deduction",
    )
    onb_p.add_argument("--top-n", type=int, default=5, dest="top_n", help="Top-N Choke Points to report")
    onb_p.add_argument("--json", action="store_true", help="Emit JSON output")
    onb_p.add_argument("--format", choices=("text", "json"), default="text")

    # gate (N2-2 diff-aware PR gate)
    gate_p = sub.add_parser(
        "gate",
        help="Diff-aware PR gate: only newly introduced reachable risks fail (baseline suppression)",
    )
    gate_p.add_argument("--workspace", required=True, help="Path to workspace directory")
    gate_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    gate_p.add_argument(
        "--baseline",
        default="",
        help="Baseline JSON document listing suppressed finding keys",
    )
    gate_p.add_argument(
        "--diff-paths",
        default="",
        help="Changed-path list (JSON array or one path per line) for diff-aware gating",
    )
    gate_p.add_argument(
        "--write-baseline",
        default="",
        dest="write_baseline",
        help="Write the current findings as a baseline document to this path",
    )
    gate_p.add_argument("--json", action="store_true", help="Emit JSON output")
    gate_p.add_argument(
        "--format", choices=("text", "json", "sarif"), default="text",
        help="Output format (sarif emits SARIF 2.1.0 for the failing findings)",
    )

    # doctor
    doc_p = sub.add_parser(
        "doctor",
        help="Check Python runtime, optional scanners, LLM/env key presence, and workspace readiness",
    )
    doc_p.add_argument("--workspace", default=None, help="Optional workspace directory to inspect")
    doc_p.add_argument("--json", action="store_true", help="Emit JSON output")
    doc_p.add_argument("--format", choices=("text", "json"), default="text")

    # mcp
    mcp_p = sub.add_parser(
        "mcp",
        help="Run zero-dependency stdio JSON-RPC 2.0 MCP server for external Coding Agents",
    )
    mcp_p.add_argument(
        "--allow-root",
        action="append",
        default=[],
        help="Restrict MCP workspace/directory access to one or more allowed root directories",
    )

    # skill
    skill_p = sub.add_parser(
        "skill",
        help="Show or install the packaged Cyber Wallfacer agent skill (SKILL.md)",
    )
    skill_sub = skill_p.add_subparsers(dest="skill_action", required=True)
    skill_sub.add_parser("show", help="Print the packaged SKILL.md to stdout")
    skill_inst = skill_sub.add_parser(
        "install",
        help="Install the packaged SKILL.md for Antigravity (agy), workspace .agents, or a custom directory",
    )
    skill_inst.add_argument(
        "--target",
        choices=("agy", "agents"),
        default="agy",
        help="Preset install target: 'agy' (~/.gemini/config/skills/wallfacer) or 'agents' (./.agents/skills/wallfacer)",
    )
    skill_inst.add_argument(
        "--dir",
        default="",
        help="Custom destination directory for SKILL.md (overrides --target)",
    )
    skill_inst.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing SKILL.md if present",
    )

    # auth-matrix
    am_p = sub.add_parser(
        "auth-matrix",
        help="Run a read-only multi-role HTTP RBAC/IDOR access matrix against an isolated target",
    )
    am_p.add_argument("--workspace", required=True)
    am_p.add_argument(
        "--path",
        action="append",
        required=True,
        dest="paths",
        help="Relative HTTP path to probe for each role (repeatable)",
    )
    am_p.add_argument("--base-url", default="", help="Override target base URL")
    am_p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds")
    am_p.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow non-loopback target URLs (disabled by default)",
    )
    am_p.add_argument("--format", choices=("json", "text"), default="json")

    # serve
    srv_p = sub.add_parser("serve", help="Launch local localhost read-only progress dashboard")
    srv_p.add_argument("--workspace", action="append", default=[], help="Workspace directory to preload")
    srv_p.add_argument("--host", default="127.0.0.1")
    srv_p.add_argument("--port", type=int, default=8765)
    srv_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    srv_p.add_argument(
        "--allow-mutations",
        action="store_true",
        help="Allow mutating POST API endpoints (disabled by default; Web runs in read-only display mode)",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute a modular Cyber Wallfacer CLI command."""
    configure_logging_from_env()
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    manager = LocalWorkspaceManager()

    try:
        if args.command == "doctor":
            return handle_doctor(args)
        if args.command == "onboard":
            return handle_onboard(manager, args)
        if args.command == "gate":
            return handle_gate(manager, args)
        if args.command == "gaps":
            return handle_gaps(manager, args)
        if args.command == "discover":
            return handle_discover(manager, args)
        if args.command == "mcp":
            return handle_mcp(manager, args)
        if args.command == "skill":
            return handle_skill(args)
        if args.command == "lab":
            return handle_lab(manager, args)
        if args.command == "serve":
            return handle_serve(args)
        if args.command == "graph":
            return handle_graph(manager, args)
        if args.command == "workspace":
            return handle_workspace(manager, args)
        if args.command == "source":
            return handle_source(manager, args)
        if args.command == "binding":
            return handle_binding(manager, args)
        if args.command == "auth-matrix":
            return handle_auth_matrix(manager, args)
        if args.command in ("align", "audit", "deduce", "verify", "close", "run"):
            return handle_pipeline(manager, args)
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except OSError:
            pass
        return 0
    except (FileNotFoundError, ValueError, KeyError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    parser.print_help(sys.stderr)
    return 2


__all__ = ["_close_chains", "_merge_unique_edges", "_pull_live_source", "_verify_chains", "main"]
