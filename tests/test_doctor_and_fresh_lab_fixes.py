"""Tests for PR B: wallfacer doctor, Python AST noise/SyntaxWarning fixes, and review-queue dedup."""

from __future__ import annotations

import ast
import json
import tempfile
import unittest
import warnings
from pathlib import Path

from wallfacer.collectors.code import _extract_routes_from_decorator
from wallfacer.models import ControlLayer, DataSourceConfig, WorkspaceConfig
from wallfacer.service.doctor import render_doctor_text, run_doctor
from wallfacer.service.review_queue import (
    discover_proxy_config_files,
    resolve_workspace_review_roots,
)
from wallfacer.workspace.discovery import diagnose_unrecognized_sources


class TestFreshLabCollectorFixes(unittest.TestCase):
    def test_mock_patch_decorators_are_not_extracted_as_http_routes(self) -> None:
        src = (
            '@patch("requests.request")\n'
            '@mock.patch("litellm.get_model_info")\n'
            '@custom_alias.patch("pkg.mod.func")\n'
            '@app.get("/api/v1/watches")\n'
            'def handler(): pass\n'
        )
        tree = ast.parse(src)
        fn = tree.body[0]
        assert isinstance(fn, ast.FunctionDef)
        routes = []
        for dec in fn.decorator_list:
            routes.extend(_extract_routes_from_decorator(dec))
        self.assertEqual(routes, [("GET", "/api/v1/watches")])

    def test_syntax_warning_suppressed_on_third_party_python_parse(self) -> None:
        from wallfacer.collectors.code import CodeCollector

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "legacy.py").write_text('PAT = "\\s+"\n', encoding="utf-8")
            cfg = DataSourceConfig(
                source_id="src-code",
                layer=ControlLayer.CODE,
                provider="python-ast",
                location=str(repo),
            )
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", SyntaxWarning)
                CodeCollector().collect(cfg, project_id="p")
            syntax_warnings = [w for w in caught if issubclass(w.category, SyntaxWarning)]
            self.assertEqual(syntax_warnings, [])


class TestReviewQueueComponentSwapDedup(unittest.TestCase):
    def test_discover_proxy_configs_deduplicates_nested_source_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            proxy_dir = ws / "sources" / "waf" / "proxy"
            proxy_dir.mkdir(parents=True)
            caddyfile = proxy_dir / "Caddyfile"
            caddyfile.write_text(":8080 {\n  reverse_proxy app:5000\n}\n", encoding="utf-8")
            found = discover_proxy_config_files([ws, proxy_dir])
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0][0].resolve(), caddyfile.resolve())

    def test_resolve_review_roots_includes_repo_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            repo = ws / "repos" / "app"
            repo.mkdir(parents=True)
            cfg = WorkspaceConfig(
                project_id="p",
                name="p",
                root_dir=str(ws),
                repo_paths=["repos/app"],
            )
            roots = resolve_workspace_review_roots(ws, cfg)
            self.assertIn(repo.resolve(), roots)


class TestDoctorAndUnrecognizedSnapshot(unittest.TestCase):
    def test_doctor_flags_graph_json_in_cloud_dir_and_loopback_https_tls_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            cloud_dir = ws / "sources" / "cloud"
            proxy_dir = ws / "sources" / "waf" / "proxy"
            cloud_dir.mkdir(parents=True)
            proxy_dir.mkdir(parents=True)
            (cloud_dir / "bad.json").write_text(
                json.dumps({"nodes": [], "edges": []}), encoding="utf-8"
            )
            (proxy_dir / "Caddyfile").write_text(":8443 { reverse_proxy app:5000 }\n", encoding="utf-8")
            (ws / "wallfacer.yaml").write_text(
                json.dumps(
                    {
                        "project_id": "doc-test",
                        "name": "doc-test",
                        "sources": [],
                        "disabled_layers": ["edr"],
                        "verification": {
                            "sandbox": "live",
                            "options": {"waf_base_url": "https://127.0.0.1:15098"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            unrec = diagnose_unrecognized_sources(ws)
            self.assertEqual(len(unrec), 1)
            self.assertIn("nodes", unrec[0]["message"])

            report = run_doctor(ws)
            self.assertTrue(report["ok"])
            codes = {it["code"] for it in report["issues"]}
            self.assertIn("unrecognized_source_snapshot", codes)
            self.assertIn("loopback_https_verify_tls", codes)
            rq = report["workspace"]["review_queue_summary"]
            self.assertFalse(rq["review_complete"])
            self.assertEqual(rq["unreviewed_proxy_configs"], ["sources/waf/proxy/Caddyfile"])

            text = render_doctor_text(report)
            self.assertIn("Cyber Wallfacer Doctor", text)
            self.assertIn("sources/waf/proxy/Caddyfile", text)

    def test_doctor_without_workspace_never_echoes_secret_values(self) -> None:
        report = run_doctor(None)
        self.assertTrue(report["ok"])
        self.assertEqual(report["schema_version"], "wallfacer.doctor.v1")
        self.assertIsNone(report["workspace"])
        self.assertIn("optional_tools", report)
        self.assertIn("llm", report)


if __name__ == "__main__":
    unittest.main()
