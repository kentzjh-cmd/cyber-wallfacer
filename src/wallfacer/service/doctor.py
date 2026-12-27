"""Zero-dependency environment & workspace diagnostics (``wallfacer doctor``).

Gives new users and Coding Agents a single secret-safe command that validates:

1. Python runtime & optional local scanners (``semgrep``, ``trivy``, ``rg``, ``docker``, ``git``).
2. Workspace manifest schema, ``disabled_layers``, required env-key presence (booleans only).
3. Unrecognized JSON snapshots under ``sources/cloud/`` (preventing silent skips).
4. Loopback HTTPS ``verify_tls`` self-signed lab hint.
5. LLM readiness (``llm.providers`` or ``WALLFACER_LLM_*``, presence only — never echoing values).
6. Proxy / WAF review queue readiness (highlighting component swaps like Nginx -> Caddy).
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from wallfacer.graph import default_graph_snapshot_path, load_graph_snapshot
from wallfacer.service.review_queue import build_review_queue, resolve_workspace_review_roots
from wallfacer.workspace import LocalWorkspaceManager, load_env_local, validate_workspace_manifest
from wallfacer.workspace.discovery import diagnose_unrecognized_sources
from wallfacer.workspace.manager import _load_manifest

DOCTOR_SCHEMA_VERSION = "wallfacer.doctor.v1"

_OPTIONAL_TOOLS: tuple[tuple[str, str], ...] = (
    ("git", "Clone upstream repositories and track diff-aware PR gates"),
    ("rg", "Accelerate Agent search_code / find_config_references across large repos"),
    ("semgrep", "Emit rich SAST SARIF findings for code-layer sink warmup"),
    ("trivy", "Emit offline host/container baseline CVE snapshots"),
    ("docker", "Run isolated live target/WAF verification sandboxes"),
)


def _is_loopback_https(url: str) -> bool:
    raw = str(url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    return parsed.scheme.lower() == "https" and host in {"127.0.0.1", "localhost", "::1"}


def _check_llm_presence(ws: Any | None, merged_env: dict[str, str]) -> dict[str, Any]:
    pool_providers = ws.llm_pool.providers if ws is not None else ()
    if pool_providers:
        providers = []
        ready_count = 0
        for p in pool_providers:
            key_name = str(p.api_key_env or "").strip()
            present = bool(merged_env.get(key_name)) if key_name else True
            if present:
                ready_count += 1
            providers.append(
                {
                    "provider_id": p.provider_id,
                    "model": p.model,
                    "api_key_env": key_name,
                    "credential_present": present,
                }
            )
        return {
            "mode": "pool",
            "ready": ready_count > 0,
            "providers": providers,
        }

    base_url = bool(merged_env.get("WALLFACER_LLM_BASE_URL"))
    model = bool(merged_env.get("WALLFACER_LLM_MODEL"))
    api_key = bool(merged_env.get("WALLFACER_LLM_API_KEY"))
    return {
        "mode": "single_env",
        "ready": base_url and model,
        "env_present": {
            "WALLFACER_LLM_BASE_URL": base_url,
            "WALLFACER_LLM_MODEL": model,
            "WALLFACER_LLM_API_KEY": api_key,
        },
    }


def run_doctor(workspace_dir: str | Path | None = None) -> dict[str, Any]:
    """Inspect runtime environment, optional tools, and optional workspace readiness."""
    py_ok = sys.version_info >= (3, 10)
    tools: dict[str, dict[str, Any]] = {}
    for name, purpose in _OPTIONAL_TOOLS:
        tools[name] = {"available": shutil.which(name) is not None, "purpose": purpose}

    merged_env = dict(os.environ)
    issues: list[dict[str, str]] = []
    next_steps: list[str] = []
    if not py_ok:
        issues.append(
            {
                "severity": "error",
                "code": "python_version",
                "message": f"Python >= 3.10 is required; detected {sys.version.split()[0]}.",
            }
        )

    ws_report: dict[str, Any] | None = None
    ws_obj = None
    if workspace_dir is not None and str(workspace_dir).strip():
        root = Path(workspace_dir).resolve()
        manifest_path = root / "wallfacer.yaml"
        if not manifest_path.is_file():
            issues.append(
                {
                    "severity": "error",
                    "code": "missing_manifest",
                    "message": f"No wallfacer.yaml found at {root}.",
                }
            )
            next_steps.append(f"wallfacer discover {root} --dry-run --json")
            next_steps.append(f"wallfacer workspace init {root} --auto")
        else:
            env_local = load_env_local(root)
            for k, v in env_local.items():
                merged_env.setdefault(k, v)
            mgr = LocalWorkspaceManager()
            schema_valid = True
            ws_obj = None
            try:
                ws_obj = mgr.load_workspace(str(root))
                manifest_dict = _load_manifest((root / "wallfacer.yaml").read_text(encoding="utf-8"))
                val = validate_workspace_manifest(manifest_dict)
                schema_valid = val.valid
                for val_issue in val.issues:
                    if val_issue.severity == "error":
                        issues.append(
                            {
                                "severity": "error",
                                "code": "manifest_schema",
                                "message": f"{val_issue.field_path}: {val_issue.message}",
                            }
                        )
            except Exception as exc:
                schema_valid = False
                issues.append(
                    {
                        "severity": "error",
                        "code": "manifest_load_error",
                        "message": f"Failed to load/validate wallfacer.yaml: {exc}",
                    }
                )
            if ws_obj is None:
                next_steps.append(f"Fix wallfacer.yaml syntax/schema errors in {root}.")
                return {
                    "schema_version": DOCTOR_SCHEMA_VERSION,
                    "ok": False,
                    "python": {"version": sys.version.split()[0], "ok": py_ok},
                    "optional_tools": tools,
                    "llm": {"ready": False, "mode": "none"},
                    "workspace": {
                        "workspace_dir": str(root),
                        "manifest_exists": True,
                        "schema_valid": False,
                    },
                    "issues": issues,
                    "next_steps": next_steps,
                }

            req_keys = mgr.collect_required_env_keys(ws_obj)
            env_keys_present = {k: bool(merged_env.get(k)) for k in req_keys}
            missing_keys = [k for k, ok in env_keys_present.items() if not ok]
            if missing_keys:
                issues.append(
                    {
                        "severity": "warning",
                        "code": "missing_env_keys",
                        "message": f"Missing env key(s) in .env.local/environment: {', '.join(missing_keys)}.",
                    }
                )
                next_steps.append(f"Populate {', '.join(missing_keys)} in {root / '.env.local'} (chmod 600).")

            unrecognized = diagnose_unrecognized_sources(root)
            for unrec_item in unrecognized:
                issues.append(
                    {
                        "severity": "warning",
                        "code": "unrecognized_source_snapshot",
                        "message": unrec_item["message"],
                    }
                )

            vopts = ws_obj.verification.options or {}
            waf_url = str(vopts.get("waf_base_url") or "")
            if _is_loopback_https(waf_url) and vopts.get("verify_tls") is None:
                issues.append(
                    {
                        "severity": "warning",
                        "code": "loopback_https_verify_tls",
                        "message": (
                            f"waf_base_url ({waf_url}) uses loopback HTTPS without explicit "
                            "verify_tls; set verification.options.verify_tls=false if using a "
                            "self-signed lab certificate."
                        ),
                    }
                )

            review_roots = resolve_workspace_review_roots(root, ws_obj)
            snap_path = default_graph_snapshot_path(root)
            store = load_graph_snapshot(snap_path, project_id=ws_obj.project_id)
            queue = build_review_queue(
                root,
                store=store,
                roots=review_roots,
                project_id=ws_obj.project_id,
                revalidate_anchors=True,
            )
            unreviewed_proxies = [
                it for it in queue["items"] if it.get("kind") == "web_proxy_config"
            ]
            if unreviewed_proxies:
                next_steps.append(
                    "Call MCP wallfacer_get_review_queue (or inspect & assert via "
                    "wallfacer_assert_finding/wallfacer_assert_link) for "
                    f"{len(unreviewed_proxies)} unreviewed proxy config(s)."
                )

            ws_report = {
                "workspace": str(root),
                "project_id": ws_obj.project_id,
                "schema_valid": schema_valid,
                "disabled_layers": [lv.value for lv in ws_obj.disabled_layers],
                "sources": [
                    {"source_id": s.source_id, "layer": s.layer.value, "provider": s.provider, "location": s.location}
                    for s in ws_obj.sources
                ],
                "sandbox": ws_obj.verification.sandbox,
                "env_keys_present": env_keys_present,
                "unrecognized_sources": unrecognized,
                "review_queue_summary": {
                    "review_complete": queue["review_complete"],
                    "high_priority_unreviewed": queue["high_priority_unreviewed"],
                    "unreviewed_proxy_configs": [it.get("location") for it in unreviewed_proxies],
                    "stale_reversions": queue.get("stale_reversions") or {},
                },
            }

    llm = _check_llm_presence(ws_obj, merged_env)
    if not llm["ready"] and llm["mode"] == "single_env":
        next_steps.append(
            "Optional for LLM discovery: set WALLFACER_LLM_BASE_URL, WALLFACER_LLM_MODEL, "
            "and WALLFACER_LLM_API_KEY (or declare llm.providers in wallfacer.yaml). "
            "Deterministic 0-token workflows work without an LLM."
        )

    has_error = any(it["severity"] == "error" for it in issues)
    return {
        "schema_version": DOCTOR_SCHEMA_VERSION,
        "ok": not has_error,
        "python": {"version": sys.version.split()[0], "ok": py_ok},
        "optional_tools": tools,
        "llm": llm,
        "workspace": ws_report,
        "issues": issues,
        "next_steps": next_steps,
    }


def render_doctor_text(report: dict[str, Any]) -> str:
    """Render a compact human-readable doctor summary."""
    lines = [
        f"Cyber Wallfacer Doctor — {'OK' if report['ok'] else 'ISSUES FOUND'}",
        f"- Python: {report['python']['version']} ({'ok' if report['python']['ok'] else 'need >=3.10'})",
        "- Optional tools: "
        + ", ".join(
            f"{name}={'ok' if meta['available'] else 'missing'}"
            for name, meta in report["optional_tools"].items()
        ),
        f"- LLM configured: {'yes' if report['llm']['ready'] else 'no (0-token deterministic mode ready)'} ({report['llm']['mode']})",
    ]
    ws = report.get("workspace")
    if ws:
        lines.append(
            f"- Workspace: {ws['project_id']} (sandbox={ws['sandbox']}, sources={len(ws['sources'])}, "
            f"disabled_layers={ws['disabled_layers'] or 'none'})"
        )
        rq = ws["review_queue_summary"]
        lines.append(
            f"- Review queue: complete={rq['review_complete']}, "
            f"high_unreviewed={rq['high_priority_unreviewed']}, "
            f"unreviewed_proxies={rq['unreviewed_proxy_configs'] or 'none'}"
        )
    if report["issues"]:
        lines.append("Issues:")
        for it in report["issues"]:
            lines.append(f"  [{it['severity']}] {it['code']}: {it['message']}")
    if report["next_steps"]:
        lines.append("Next steps:")
        for step in report["next_steps"]:
            lines.append(f"  - {step}")
    return "\n".join(lines)


__all__ = ["DOCTOR_SCHEMA_VERSION", "render_doctor_text", "run_doctor"]
