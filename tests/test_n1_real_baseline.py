"""Zero-token tests for N1-5: offline real-product precision baseline (no Docker, no LLM).

Pins the N1-5 contract from PRD §6.9, §7.2 items 4 and 10:

1. the offline fixture manifest runs on the stdlib `SecurityGraph` with no
   Docker and no LLM, and reports per-layer recall/precision plus noise
   reduction;
2. every annotated expected finding is matched;
3. the fixture set includes a non-code workspace (K8s/IAM/CI snapshots).
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from wallfacer.service.real_baseline import run_fixture_suite

_REPO_ROOT = Path(__file__).resolve().parent.parent
_FIXTURES = _REPO_ROOT / "benchmarks" / "real" / "fixtures.json"
_RUNNER = _REPO_ROOT / "scripts" / "run_real_product_baseline.py"


class RealProductBaselineTests(unittest.TestCase):
    def _load(self) -> dict:
        return json.loads(_FIXTURES.read_text(encoding="utf-8"))

    def test_fixture_manifest_exists_and_has_annotations(self) -> None:
        doc = self._load()
        self.assertEqual(doc["schema_version"], "wallfacer.real-baseline.v1")
        fixtures = doc["fixtures"]
        self.assertGreaterEqual(len(fixtures), 2)
        for fixture in fixtures:
            self.assertTrue(fixture.get("fixture_id"))
            self.assertTrue(fixture.get("workspace"))
            self.assertTrue(fixture.get("expected_findings"))

    def test_fixture_set_includes_a_non_code_workspace(self) -> None:
        doc = self._load()
        non_code = [f for f in doc["fixtures"] if f.get("is_non_code")]
        self.assertTrue(non_code, "fixture set must include a non-code workspace")
        self.assertTrue(any("k8s" in f["workspace"] for f in non_code))

    def test_baseline_runs_offline_and_matches_expected(self) -> None:
        doc = self._load()
        report = run_fixture_suite(doc["fixtures"], repo_root=_REPO_ROOT)
        self.assertTrue(report["all_expected_matched"])
        for result in report["results"]:
            self.assertEqual(result["matched_findings"], result["expected_findings"])
            self.assertIn("by_layer", result)
            for layer_metrics in result["by_layer"].values():
                self.assertIn("recall", layer_metrics)
                self.assertIn("precision", layer_metrics)
            self.assertIn("noise_reduction", result)

    def test_reproducible_runner_script_exists(self) -> None:
        self.assertTrue(_RUNNER.is_file(), "scripts/run_real_product_baseline.py missing")
        self.assertTrue((_REPO_ROOT / "benchmarks" / "real" / "README.md").is_file())

    def test_fixtures_do_not_depend_on_gitignored_paths(self) -> None:
        from wallfacer.service.real_baseline import _is_git_ignored
        from wallfacer.workspace import LocalWorkspaceManager

        doc = self._load()
        fixture_ids = {f["fixture_id"] for f in doc["fixtures"]}
        self.assertIn("dolibarr-benchmark-offline", fixture_ids)
        mgr = LocalWorkspaceManager()
        for fixture in doc["fixtures"]:
            ws_dir = (_REPO_ROOT / fixture["workspace"]).resolve()
            ws = mgr.load_workspace(str(ws_dir))
            for src in ws.sources:
                loc = (ws_dir / src.location).resolve()
                self.assertFalse(
                    _is_git_ignored(loc, _REPO_ROOT),
                    f"Fixture {fixture['fixture_id']} source {src.source_id} points to git-ignored path {src.location}",
                )
        # Verify git-ignored repos/ checkouts are explicitly recognized and excluded.
        self.assertTrue(
            _is_git_ignored(_REPO_ROOT / "examples/java-lab/repos/ruoyi-vue", _REPO_ROOT)
        )
        self.assertTrue(
            _is_git_ignored(_REPO_ROOT / "examples/juice-shop-lab/repos/juice-shop", _REPO_ROOT)
        )


if __name__ == "__main__":
    unittest.main()
