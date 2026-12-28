"""Zero-LLM blank-client wheel E2E verifier for CI and local release smoke tests.

Verifies that an installed ``cyber-wallfacer`` wheel works from a clean environment
(no ``PYTHONPATH``, no repo checkout on ``sys.path``):
1. ``wallfacer skill install`` extracts the packaged ``SKILL.md``.
2. ``wallfacer mcp`` serves all tools over stdio JSON-RPC 2.0.
3. A brand-new blank project (no ``wallfacer.yaml``) completes the full 5-step
   MCP loop through ``wallfacer_close_chain`` with ``closed=True`` and
   ``control_passed=True``.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def _rpc_call(
    proc: subprocess.Popen[str],
    req_id: int,
    method: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    proc.stdin.write(json.dumps(payload) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        stderr_out = proc.stderr.read() if proc.stderr is not None else ""
        raise RuntimeError(f"MCP server closed stdout unexpectedly during {method}: {stderr_out}")
    resp = json.loads(line)
    if "error" in resp:
        raise RuntimeError(f"MCP RPC error in {method}: {resp['error']}")
    result = resp.get("result")
    if not isinstance(result, dict):
        raise RuntimeError(f"Unexpected MCP result for {method}: {resp!r}")
    return result


def _tool_call(
    proc: subprocess.Popen[str],
    req_id: int,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    result = _rpc_call(proc, req_id, "tools/call", {"name": name, "arguments": arguments})
    if result.get("isError"):
        raise RuntimeError(f"MCP tool {name} returned isError=True: {result}")
    content = result.get("content") or []
    if not content or not isinstance(content[0], dict):
        raise RuntimeError(f"MCP tool {name} returned empty content: {result}")
    parsed = json.loads(str(content[0].get("text") or "{}"))
    if not isinstance(parsed, dict):
        raise RuntimeError(f"MCP tool {name} returned non-object payload: {parsed!r}")
    return parsed


def _create_blank_project(project_dir: Path) -> None:
    (project_dir / "app").mkdir(parents=True, exist_ok=True)
    (project_dir / "waf").mkdir(parents=True, exist_ok=True)
    (project_dir / "app" / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n\n"
        "@app.get('/api/orders/search')\n"
        "def search_orders(q: str, db):\n"
        "    return db.execute(f'SELECT * FROM orders WHERE q = {q}')\n",
        encoding="utf-8",
    )
    (project_dir / "sast.sarif").write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "semgrep"}},
                        "results": [
                            {
                                "ruleId": "python.lang.security.audit.formatted-sql-query",
                                "message": {"text": "SQL injection in search_orders"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "app/main.py"},
                                            "region": {"startLine": 6},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (project_dir / "waf" / "rules.conf").write_text(
        "SecRuleEngine DetectionOnly\n",
        encoding="utf-8",
    )


def run_verification(wallfacer_bin: str) -> None:
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    with tempfile.TemporaryDirectory(prefix="wallfacer-blank-wheel-e2e-") as tmp:
        tmp_path = Path(tmp)
        skills_dir = tmp_path / "skills"
        project_dir = tmp_path / "blank-app"
        _create_blank_project(project_dir)

        # 1. Verify packaged SKILL.md installation from wheel
        skill_proc = subprocess.run(
            [wallfacer_bin, "skill", "install", "--target", "agy", "--dir", str(skills_dir)],
            cwd=str(tmp_path),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if skill_proc.returncode != 0:
            raise RuntimeError(
                f"wallfacer skill install failed ({skill_proc.returncode}): "
                f"{skill_proc.stdout}\n{skill_proc.stderr}"
            )
        installed_skill = skills_dir / "SKILL.md"
        if not installed_skill.is_file():
            raise RuntimeError(f"Expected packaged SKILL.md at {installed_skill}")
        skill_text = installed_skill.read_text(encoding="utf-8")
        if "wallfacer_closure" not in skill_text:
            raise RuntimeError("Installed SKILL.md is missing wallfacer_closure")

        # 2. Run pure-MCP stdio 5-step onboarding & closure loop
        proc = subprocess.Popen(
            [wallfacer_bin, "mcp", "--allow-root", str(project_dir)],
            cwd=str(tmp_path),
            env=clean_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            init_resp = _rpc_call(proc, 1, "initialize", {})
            if "protocolVersion" not in init_resp:
                raise RuntimeError(f"Missing protocolVersion in initialize: {init_resp}")

            tools_resp = _rpc_call(proc, 2, "tools/list", {})
            tools = tools_resp.get("tools") or []
            if len(tools) != 10:
                raise RuntimeError(f"Expected 10 canonical MCP tools, got {len(tools)}")

            disc = _tool_call(
                proc, 3, "wallfacer_workspace", {"action": "discover", "directory": str(project_dir)}
            )
            discovered_layers = {str(s.get("layer")) for s in (disc.get("sources") or [])}
            if not {"code", "waf"}.issubset(discovered_layers):
                raise RuntimeError(f"Expected code & waf layers discovered, got {discovered_layers}")

            init_ws = _tool_call(
                proc,
                4,
                "wallfacer_workspace",
                {
                    "action": "init",
                    "directory": str(project_dir),
                    "disabled_layers": ["edr", "host", "cloud"],
                },
            )
            if not init_ws.get("written"):
                raise RuntimeError(f"wallfacer_workspace(init) failed: {init_ws}")

            readiness = _tool_call(
                proc, 5, "wallfacer_workspace", {"action": "readiness", "workspace": str(project_dir)}
            )
            if not readiness.get("ready"):
                raise RuntimeError(f"Workspace not ready after init: {readiness}")

            pipeline = _tool_call(
                proc,
                6,
                "wallfacer_run_pipeline",
                {"workspace": str(project_dir), "verify": True},
            )
            chains = pipeline.get("chains") or []
            if len(chains) != 1:
                raise RuntimeError(f"Expected 1 deduced chain, got {len(chains)}: {pipeline}")
            chain_id = str(chains[0]["chain_id"])

            brief = _tool_call(
                proc,
                7,
                "wallfacer_closure",
                {"action": "brief", "workspace": str(project_dir), "chain_id": chain_id},
            )
            route = (brief.get("entry") or {}).get("route")
            if route != "/api/orders/search":
                raise RuntimeError(f"Expected extracted route '/api/orders/search', got {route!r}")

            closed = _tool_call(
                proc,
                8,
                "wallfacer_closure",
                {
                    "action": "close_chain",
                    "workspace": str(project_dir),
                    "chain_id": chain_id,
                    "action_type": "code_patch",
                    "apply_sandbox": True,
                },
            )
            if not closed.get("closed") or closed.get("control_passed") is not True:
                raise RuntimeError(f"Expected closed=True and control_passed=True, got {closed}")

            print(
                f"Blank-client wheel MCP E2E passed: tools={len(tools)}, "
                f"route={route}, chain_id={chain_id}, closed={closed['closed']}, "
                f"control_passed={closed['control_passed']}"
            )
        finally:
            if proc.stdin is not None:
                proc.stdin.close()
            proc.terminate()
            proc.wait(timeout=10)

        # 3. Quickstart N2 surfaces work from the wheel with no extra dependencies
        onboard_proc = subprocess.run(
            [wallfacer_bin, "onboard", str(project_dir), "--json"],
            cwd=str(tmp_path),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if onboard_proc.returncode != 0:
            raise RuntimeError(
                f"wallfacer onboard failed ({onboard_proc.returncode}): "
                f"{onboard_proc.stdout}\n{onboard_proc.stderr}"
            )
        onboard_payload = json.loads(onboard_proc.stdout)
        if onboard_payload.get("schema_version") != "wallfacer.onboarding.v1":
            raise RuntimeError(
                f"wallfacer onboard returned an unexpected payload: {onboard_payload}"
            )
        if onboard_payload.get("llm_calls") != 0:
            raise RuntimeError(f"wallfacer onboard must stay zero-token: {onboard_payload}")

        gate_proc = subprocess.run(
            [wallfacer_bin, "gate", "--workspace", str(project_dir), "--format", "json"],
            cwd=str(tmp_path),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if gate_proc.returncode not in (0, 1):
            raise RuntimeError(
                f"wallfacer gate crashed ({gate_proc.returncode}): "
                f"{gate_proc.stdout}\n{gate_proc.stderr}"
            )
        gate_payload = json.loads(gate_proc.stdout)
        if "schema_version" not in gate_payload:
            raise RuntimeError(f"wallfacer gate payload is missing schema_version: {gate_payload}")

        print(
            f"Blank-client quickstart N2 surfaces passed: "
            f"onboard_schema={onboard_payload['schema_version']}, "
            f"gate_schema={gate_payload['schema_version']}, gate_exit={gate_proc.returncode}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wallfacer-bin", default="wallfacer", help="Path to installed wallfacer CLI")
    args = parser.parse_args()
    run_verification(args.wallfacer_bin)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
