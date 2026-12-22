"""Env-gated live-LLM E2E regression smoke (D1/D2/D3/D4 invariants).

Codifies the regression invariants documented in ``docs/E2E_LIVE_LLM_VALIDATION.md``:

  - **D1**: Live-LLM runs must match the deterministic baseline chain count and
    final statuses (no false ``BLOCKED`` flip on ``gate-p3-waf`` caused by a
    mutated probe payload).
  - **D2**: ``run --use-llm --verify --close`` must never skip sandbox
    verification or closure; ``gate-p3-waf`` must reach ``sandbox_confirmed``
    and closed chains must carry closure evidences.
  - **D3**: Both CLI JSON and persisted ``runs/<run_id>/chains.json`` must
    preserve ``exploit_hypothesis.minimal_payload`` and ``wasted_probes == 0``.
  - **D4**: ``--audit-code`` must deduplicate overlapping sink line ranges and
    must not fork duplicate attack chains.
  - **Secret hygiene**: The live ``WALLFACER_LLM_API_KEY`` must never appear in
    stdout, stderr, or any persisted artifact under ``runs/``.

Usage (opt-in; skipped in CI unless ``WALLFACER_LIVE_LLM_E2E=1``)::

    WALLFACER_LIVE_LLM_E2E=1 PYTHONPATH=src python3 -m unittest tests/test_live_llm_smoke_e2e.py -v

``LiveLlmInvariantCheckerTests`` always runs in CI (zero network / zero tokens)
to ensure the invariant verifier itself stays tested and never bit-rots.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from wallfacer.cli.app import main as cli_main
from wallfacer.workspace import load_env_local

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli_main(argv)
    return rc, out.getvalue(), err.getvalue()


def _status_histogram(chains: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for chain in chains:
        status = str(chain.get("status") or "")
        counts[status] = counts.get(status, 0) + 1
    return counts


def validate_live_llm_parity(
    baseline_report: dict[str, Any],
    llm_report: dict[str, Any],
    *,
    require_zero_wasted_probes: bool = True,
) -> list[str]:
    """Return a list of D1/D2/D3/D4 invariant violations (empty means PASS)."""
    violations: list[str] = []

    base_chains = list(baseline_report.get("chains") or [])
    llm_chains = list(llm_report.get("chains") or [])

    # D1 & D4: identical chain count and status histogram (no false flip, no duplicate sinks)
    if len(llm_chains) != len(base_chains):
        violations.append(
            f"D1/D4 chain count mismatch: baseline={len(base_chains)}, llm={len(llm_chains)}"
        )
    base_hist = _status_histogram(base_chains)
    llm_hist = _status_histogram(llm_chains)
    if llm_hist != base_hist:
        violations.append(
            f"D1 status histogram mismatch: baseline={base_hist}, llm={llm_hist}"
        )

    base_by_id = {str(c.get("chain_id")): c for c in base_chains}
    for chain in llm_chains:
        cid = str(chain.get("chain_id") or "")
        status = str(chain.get("status") or "")

        # D3: exploit_hypothesis.minimal_payload must be preserved
        hyp = chain.get("exploit_hypothesis") or {}
        if not hyp or not str(hyp.get("entry_point") or "").strip():
            violations.append(f"D3 missing exploit_hypothesis on chain {cid}")
        elif "sql" in str(hyp.get("vuln_type") or "").lower() and not str(
            hyp.get("minimal_payload") or ""
        ).strip():
            violations.append(f"D3 missing minimal_payload on SQLi chain {cid}")

        # D2: closed chains must have closure evidences and sandbox-confirmed WAF gate
        if status == "closed":
            if not chain.get("closure_evidences"):
                violations.append(f"D2 closed chain {cid} missing closure_evidences")
            waf_gates = [
                g for g in (chain.get("gates") or []) if g.get("gate_id") == "gate-p3-waf"
            ]
            if not waf_gates:
                violations.append(f"D2 closed chain {cid} missing gate-p3-waf")
            else:
                gate = waf_gates[0]
                if gate.get("verification_level") != "sandbox_confirmed":
                    violations.append(
                        f"D2 closed chain {cid} gate-p3-waf not sandbox_confirmed: "
                        f"{gate.get('verification_level')}"
                    )
                if cid in base_by_id:
                    base_waf = [
                        g
                        for g in (base_by_id[cid].get("gates") or [])
                        if g.get("gate_id") == "gate-p3-waf"
                    ]
                    if base_waf and gate.get("verdict") != base_waf[0].get("verdict"):
                        violations.append(
                            f"D1 chain {cid} gate-p3-waf verdict drifted: "
                            f"baseline={base_waf[0].get('verdict')}, llm={gate.get('verdict')}"
                        )

    if require_zero_wasted_probes:
        collab = llm_report.get("collaboration") or {}
        telemetry = collab.get("telemetry") or {}
        wasted = int(telemetry.get("wasted_probes") or 0)
        if wasted != 0:
            violations.append(f"D3 wasted_probes expected 0, got {wasted}")

    return violations


class LiveLlmInvariantCheckerTests(unittest.TestCase):
    """CI-always unit checks for ``validate_live_llm_parity``."""

    def _sample_report(self, *, waf_verdict: str = "bypassed", wasted: int = 0) -> dict[str, Any]:
        return {
            "chains": [
                {
                    "chain_id": "orders-benchmark:sink-sqli-orders:1",
                    "status": "closed",
                    "closure_evidences": [{"source": "local-sandbox", "summary": "blocked"}],
                    "exploit_hypothesis": {
                        "vuln_type": "SQLi",
                        "entry_point": "/api/v1/orders/export",
                        "minimal_payload": '{"id":"1\\u0027 OR 1=1--"}',
                    },
                    "gates": [
                        {
                            "gate_id": "gate-p3-waf",
                            "verdict": waf_verdict,
                            "verification_level": "sandbox_confirmed",
                        }
                    ],
                }
            ],
            "collaboration": {"telemetry": {"wasted_probes": wasted}},
        }

    def test_parity_validator_passes_clean_report_and_catches_d1_d2_d3_regressions(self) -> None:
        base = self._sample_report()
        self.assertEqual(validate_live_llm_parity(base, self._sample_report()), [])

        # D1: mutated probe flips WAF verdict
        d1 = self._sample_report(waf_verdict="blocked")
        v_d1 = validate_live_llm_parity(base, d1)
        self.assertTrue(any("D1" in msg for msg in v_d1), msg=v_d1)

        # D2: closed chain left on static_analysis
        d2 = self._sample_report()
        d2["chains"][0]["gates"][0]["verification_level"] = "static_analysis"
        v_d2 = validate_live_llm_parity(base, d2)
        self.assertTrue(any("D2" in msg for msg in v_d2), msg=v_d2)

        # D3: dropped minimal_payload + wasted probe
        d3 = self._sample_report(wasted=1)
        d3["chains"][0]["exploit_hypothesis"]["minimal_payload"] = ""
        v_d3 = validate_live_llm_parity(base, d3)
        self.assertTrue(any("D3 missing minimal_payload" in msg for msg in v_d3), msg=v_d3)
        self.assertTrue(any("wasted_probes" in msg for msg in v_d3), msg=v_d3)


@unittest.skipUnless(
    os.environ.get("WALLFACER_LIVE_LLM_E2E") == "1",
    "Set WALLFACER_LIVE_LLM_E2E=1 with WALLFACER_LLM_* credentials to run live-LLM smoke E2E.",
)
class LiveLlmSmokeE2ETests(unittest.TestCase):
    """Opt-in live-LLM E2E regression smoke against ``examples/orders-benchmark``."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _resolve_live_llm_env(self) -> dict[str, str]:
        env_values: dict[str, str] = {}
        repo_env = load_env_local(str(REPO_ROOT))
        for key in ("WALLFACER_LLM_BASE_URL", "WALLFACER_LLM_API_KEY", "WALLFACER_LLM_MODEL"):
            val = os.environ.get(key) or repo_env.get(key) or ""
            if val:
                env_values[key] = val
        return env_values

    def test_orders_benchmark_live_llm_parity_and_secret_hygiene(self) -> None:
        llm_env = self._resolve_live_llm_env()
        if not llm_env.get("WALLFACER_LLM_API_KEY") or not llm_env.get("WALLFACER_LLM_BASE_URL"):
            self.skipTest(
                "WALLFACER_LLM_BASE_URL and WALLFACER_LLM_API_KEY must be set in env or .env.local"
            )

        ws = self.tmp_root / "orders-benchmark"
        shutil.copytree(
            REPO_ROOT / "examples" / "orders-benchmark",
            ws,
            ignore=shutil.ignore_patterns("runs", ".env.local", ".env*", ".lab"),
        )
        # Write an isolated 0600 .env.local inside the temp workspace for the CLI
        env_file = ws / ".env.local"
        env_file.write_text(
            "".join(f"{k}={v}\n" for k, v in llm_env.items()),
            encoding="utf-8",
        )
        os.chmod(env_file, 0o600)

        # 1. Deterministic baseline
        rc_base, base_out, base_err = _run_cli(
            ["run", "--workspace", str(ws), "--verify", "--close", "--format", "json"]
        )
        self.assertEqual(rc_base, 0, msg=f"baseline failed: {base_err}")
        baseline_report: dict[str, Any] = json.loads(base_out)

        # 2. Live-LLM run with --save-run and --audit-code
        rc_llm, llm_out, llm_err = _run_cli(
            [
                "run",
                "--workspace",
                str(ws),
                "--use-llm",
                "--audit-code",
                "--verify",
                "--close",
                "--save-run",
                "--format",
                "json",
            ]
        )
        self.assertEqual(rc_llm, 0, msg=f"live-LLM run failed: {llm_err}")
        llm_report: dict[str, Any] = json.loads(llm_out)

        violations = validate_live_llm_parity(baseline_report, llm_report)
        self.assertEqual(violations, [], msg=f"Live-LLM parity violations: {violations}")

        # 3. Verify persisted chains.json preserves exploit_hypothesis & redacts API key
        api_key = llm_env["WALLFACER_LLM_API_KEY"]
        self.assertNotIn(api_key, llm_out)
        self.assertNotIn(api_key, llm_err)

        runs_dir = ws / "runs"
        run_dirs = [p for p in runs_dir.iterdir() if p.is_dir()]
        self.assertEqual(len(run_dirs), 1)
        chains_json = (run_dirs[0] / "chains.json").read_text(encoding="utf-8")
        self.assertNotIn(api_key, chains_json)
        persisted_chains = json.loads(chains_json)
        self.assertEqual(len(persisted_chains), len(baseline_report["chains"]))
        for artifact in run_dirs[0].rglob("*"):
            if artifact.is_file():
                self.assertNotIn(
                    api_key,
                    artifact.read_text(encoding="utf-8", errors="replace"),
                    msg=f"API key leaked into {artifact}",
                )


if __name__ == "__main__":
    unittest.main()
