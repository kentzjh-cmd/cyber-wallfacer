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
import tempfile
import unittest
from pathlib import Path

from wallfacer.service.real_baseline import evaluate_fixture, run_fixture_suite

_REPO_ROOT = Path(__file__).resolve().parent.parent
_FIXTURES = _REPO_ROOT / "benchmarks" / "real" / "fixtures.json"
_RUNNER = _REPO_ROOT / "scripts" / "run_real_product_baseline.py"

_APP_SOURCE = """import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/api/v1/items")
def list_items():
    target = request.args.get("url")
    return requests.get(target).text
"""

_CHECKOUT_SOURCE = """import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/ignored/checkout")
def ignored_route():
    target = request.args.get("url")
    return requests.get(target).text
"""


def _write_workspace(repo_root: Path, name: str, checkout_rel: str) -> None:
    """Write a minimal code workspace with one tracked and one checkout source."""
    ws_dir = repo_root / name
    (ws_dir / "sources" / "code").mkdir(parents=True)
    (ws_dir / "src").mkdir(parents=True)
    (ws_dir / checkout_rel).mkdir(parents=True)
    (ws_dir / "src" / "app.py").write_text(_APP_SOURCE, encoding="utf-8")
    (ws_dir / checkout_rel / "checkout_app.py").write_text(_CHECKOUT_SOURCE, encoding="utf-8")
    manifest = {
        "project_id": f"tmp-{name}",
        "name": name,
        "repo_paths": ["src", checkout_rel],
        "sources": [
            {
                "source_id": "src-code",
                "layer": "code",
                "provider": "python-ast",
                "mode": "offline_snapshot",
                "location": "sources/code",
            }
        ],
    }
    (ws_dir / "wallfacer.yaml").write_text(json.dumps(manifest), encoding="utf-8")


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
        doc = self._load()
        fixture_ids = {f["fixture_id"] for f in doc["fixtures"]}
        self.assertIn("dolibarr-benchmark-offline", fixture_ids)
        for fixture in doc["fixtures"]:
            result = evaluate_fixture(fixture, repo_root=_REPO_ROOT)
            self.assertEqual(
                result.matched_findings,
                result.expected_findings,
                f"Fixture {fixture['fixture_id']} lost annotated findings",
            )
            self.assertGreater(
                result.node_count,
                0,
                f"Fixture {fixture['fixture_id']} evaluated no layer at all",
            )
            self.assertTrue(
                result.by_layer,
                f"Fixture {fixture['fixture_id']} produced no per-layer metrics",
            )

    def test_gitignored_repo_checkouts_are_excluded_from_evaluated_layers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp) / "repo"
            repo_root.mkdir()
            _write_workspace(repo_root, "ws-ignored", "repos/upstream")
            _write_workspace(repo_root, "ws-plain", "vendor/upstream")
            ignored = evaluate_fixture(
                {"fixture_id": "tmp-ignored", "workspace": "ws-ignored", "expected_findings": []},
                repo_root=repo_root,
            )
            plain = evaluate_fixture(
                {"fixture_id": "tmp-plain", "workspace": "ws-plain", "expected_findings": []},
                repo_root=repo_root,
            )
            # The git-ignored 'repos/' checkout never reaches the evaluated layers:
            # only the tracked 'src' endpoint is collected.
            self.assertEqual(ignored.node_count, 1)
            # An equivalent checkout outside the ignored location is evaluated.
            self.assertEqual(plain.node_count, 2)


if __name__ == "__main__":
    unittest.main()
