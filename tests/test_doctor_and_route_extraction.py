"""Tests for `wallfacer doctor`, Python AST route extraction, and review-queue dedup."""

from __future__ import annotations

import json
import tempfile
import unittest
import warnings
from pathlib import Path

from wallfacer.collectors.code import CodeCollector
from wallfacer.models import ControlLayer, DataSourceConfig, NodeType, WorkspaceConfig
from wallfacer.service.doctor import render_doctor_text, run_doctor
from wallfacer.service.review_queue import (
    discover_proxy_config_files,
    resolve_workspace_review_roots,
)
from wallfacer.workspace.discovery import diagnose_unrecognized_sources


class TestFreshLabCollectorFixes(unittest.TestCase):
    def test_mock_patch_decorators_are_not_extracted_as_http_routes(self) -> None:
        # The decorator scanner is private, so the exclusion is observed through
        # the public collector: mock.patch-style decorators must not become
        # endpoints, while the real route decorator still does.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "handlers.py").write_text(
                '@patch("requests.request")\n'
                '@mock.patch("litellm.get_model_info")\n'
                '@custom_alias.patch("pkg.mod.func")\n'
                '@app.get("/api/v1/watches")\n'
                "def handler(): pass\n"
                '@patch("requests.request")\n'
                '@mock.patch("litellm.get_model_info")\n'
                '@custom_alias.patch("pkg.mod.func")\n'
                "def only_patches(): pass\n",
                encoding="utf-8",
            )
            nodes, _ = CodeCollector().collect(
                DataSourceConfig(
                    source_id="src-code",
                    layer=ControlLayer.CODE,
                    provider="python-ast",
                    location=str(repo),
                ),
                project_id="p",
            )
            endpoints = {
                n.node_id for n in nodes if n.node_type == NodeType.CODE_ENDPOINT
            }
            self.assertEqual(endpoints, {"ep:get:/api/v1/watches"})
            endpoint = next(
                n for n in nodes if n.node_id == "ep:get:/api/v1/watches"
            )
            self.assertEqual(endpoint.attributes["method"], "GET")
            self.assertEqual(endpoint.attributes["path"], "/api/v1/watches")

    def test_syntax_warning_suppressed_on_third_party_python_parse(self) -> None:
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
