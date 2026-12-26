"""Modular CLI command registry for workspace-driven Cyber Wallfacer operations."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CommandSpec:
    """Declarative specification for a top-level Cyber Wallfacer CLI subcommand."""

    name: str
    summary: str
    subcommands: tuple[str, ...] = ()


CLI_COMMANDS: tuple[CommandSpec, ...] = (
    CommandSpec("workspace", "Initialize, inspect, and reset project workspaces", ("init", "status", "reset")),
    CommandSpec("graph", "Inspect persistent Neo4j graph store", ("check",)),
    CommandSpec(
        "source",
        "Register, check, pull, catalog, and sync 5-layer data sources",
        ("add", "check", "pull", "catalog", "sync"),
    ),
    CommandSpec("binding", "Manage declarative code-to-cloud deployment bindings", ("add", "list")),
    CommandSpec("align", "Run deterministic and LLM-assisted cross-layer entity alignment"),
    CommandSpec("audit", "Run static AST and optional local-agent code audit"),
    CommandSpec("deduce", "Run Wallbreaker P1->P2->P3 Cyber Kill Chain reverse deduction"),
    CommandSpec("verify", "Replay exploitable candidates inside the isolated dual-container sandbox"),
    CommandSpec("close", "Rank minimal-cost patches and run sandbox proof-of-closure"),
    CommandSpec("run", "Execute end-to-end workspace sync, deduction, verification, and closure"),
    CommandSpec(
        "lab",
        "Build and operate the templated sandbox verification environment",
        ("init", "render", "build", "up", "down", "status", "destroy"),
    ),
    CommandSpec("gaps", "Emit structured blue-team visibility, verification, and closure gaps"),
    CommandSpec(
        "discover",
        "Auto-discover workspace sources (dry-run preview by default; pass --write to persist)",
    ),
    CommandSpec(
        "onboard",
        "No-Docker guided onboarding from a repo or IaC/K8s/Trivy dir to a ranked report",
    ),
    CommandSpec(
        "gate",
        "Diff-aware PR gate: only newly introduced reachable risks fail (baseline suppression)",
    ),
    CommandSpec(
        "doctor",
        "Check Python runtime, optional scanners, LLM/env key presence, and workspace readiness",
    ),
    CommandSpec("mcp", "Run zero-dependency stdio JSON-RPC 2.0 MCP server for external Coding Agents"),
    CommandSpec("skill", "Show or install the packaged Coding-Agent SKILL.md playbook", ("show", "install")),
    CommandSpec("auth-matrix", "Run read-only multi-role HTTP RBAC/IDOR matrix against an isolated target"),
    CommandSpec("serve", "Launch the local localhost Web workbench for project workspaces"),
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint delegating to the modular Cyber Wallfacer CLI runner."""
    from wallfacer.cli.app import main as cli_main

    return cli_main(argv)


__all__ = ["CLI_COMMANDS", "CommandSpec", "main"]
