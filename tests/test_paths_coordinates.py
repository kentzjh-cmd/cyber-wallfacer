"""Canonical source-coordinate tests for the Phase 0 static audit (L1)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import RegexRedactor
from wallfacer.agentcore.code_tools import (
    ListWorkspaceFilesTool,
    ReadCodeContextTool,
    SearchCodeTool,
    iter_confined_files,
    normalize_roots,
)
from wallfacer.collectors.code import CodeCollector
from wallfacer.guardrails.confinement import display_path
from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig, NodeType, RelationType
from wallfacer.paths import (
    SourceCoord,
    canonical_path,
    canonicalize_uri,
    files_match,
    finding_fingerprint,
    normalize_rel_path,
    sink_node_id,
)


class CanonicalPathTests(unittest.TestCase):
    """Unit tests for the shared coordinate primitives."""

    def test_normalize_rel_path_strips_prefixes_and_separators(self) -> None:
        self.assertEqual(normalize_rel_path("file://./src//app.py"), "src/app.py")
        self.assertEqual(normalize_rel_path("src\\app.py"), "src/app.py")
        self.assertEqual(normalize_rel_path("/src/app.py"), "src/app.py")
        self.assertEqual(normalize_rel_path("  "), "")

    def test_canonical_path_joins_repo_and_relative_path(self) -> None:
        self.assertEqual(canonical_path("orders-api", "./src/app.py"), "orders-api/src/app.py")
        self.assertEqual(canonical_path("orders-api", ""), "orders-api")

    def test_source_coord_parse_roundtrip(self) -> None:
        coord = SourceCoord.parse("orders-api/src/app.py")
        self.assertIsNotNone(coord)
        assert coord is not None
        self.assertEqual(coord.repo_id, "orders-api")
        self.assertEqual(coord.rel_path, "src/app.py")
        self.assertEqual(coord.canonical, "orders-api/src/app.py")
        self.assertIsNone(SourceCoord.parse("   "))

    def test_canonicalize_uri_with_single_repository(self) -> None:
        self.assertEqual(canonicalize_uri("src/app.py", ["orders-api"]), "orders-api/src/app.py")

    def test_canonicalize_uri_keeps_already_canonical_uri(self) -> None:
        self.assertEqual(
            canonicalize_uri("orders-api/src/app.py", ["orders-api"]), "orders-api/src/app.py"
        )

    def test_canonicalize_uri_anchors_repository_segment_when_ambiguous(self) -> None:
        self.assertEqual(
            canonicalize_uri("repos/orders-api/src/app.py", ["orders-api", "diag-svc"]),
            "orders-api/src/app.py",
        )

    def test_canonicalize_uri_does_not_guess_when_ambiguous(self) -> None:
        self.assertEqual(
            canonicalize_uri("src/app.py", ["orders-api", "diag-svc"]), "src/app.py"
        )

    def test_canonicalize_uri_resolves_absolute_paths_against_repo_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "orders-api"
            (repo / "src").mkdir(parents=True)
            target = repo / "src" / "app.py"
            self.assertEqual(
                canonicalize_uri(str(target), ["orders-api"], repo_roots=[repo]),
                "orders-api/src/app.py",
            )
            self.assertEqual(
                canonicalize_uri(target.as_uri(), ["orders-api"], repo_roots=[repo]),
                "orders-api/src/app.py",
            )

    def test_canonicalize_uri_anchors_foreign_absolute_path_on_single_repo(self) -> None:
        self.assertEqual(
            canonicalize_uri("/workspace/orders-api/src/app.py", ["orders-api"]),
            "orders-api/src/app.py",
        )

    def test_canonicalize_uri_preserves_nested_same_name_subdir_for_relative_uri(self) -> None:
        self.assertEqual(
            canonicalize_uri("src/app/handler.py", ["app"]),
            "app/src/app/handler.py",
        )

    def test_canonicalize_uri_anchors_on_the_deepest_repository_segment(self) -> None:
        # A container path repeats the repository name: only the deepest
        # occurrence is the repository root, the outer one is a mount point.
        self.assertEqual(
            canonicalize_uri("/workspace/app/repos/app/src/main.py", ["app"]),
            "app/src/main.py",
        )
        self.assertEqual(
            canonicalize_uri("/workspace/app/repos/app/src/main.py", ["app", "diag-svc"]),
            "app/src/main.py",
        )
        self.assertEqual(
            canonicalize_uri("/srv/orders-api/repos/orders-api/src/app.py", ["orders-api"]),
            "orders-api/src/app.py",
        )

    def test_canonicalize_uri_keeps_single_relative_uri_anchored_on_the_repository_root(self) -> None:
        # A relative URI has no absolute anchor, so the repository root stays
        # the prefix even when a subdirectory repeats the repository name.
        self.assertEqual(
            canonicalize_uri("repos/app/src/main.py", ["app"]),
            "app/repos/app/src/main.py",
        )

    def test_files_match_is_strict_and_rejects_cross_repository_aliases(self) -> None:
        self.assertTrue(files_match("orders-api/app.py", "orders-api/app.py"))
        self.assertTrue(files_match("./orders-api/app.py", "orders-api/app.py"))
        self.assertFalse(files_match("orders-api/app.py", "diag-svc/app.py"))
        self.assertFalse(files_match("a/app.py", "app.py"))

    def test_finding_fingerprint_is_stable_and_location_scoped(self) -> None:
        first = finding_fingerprint("orders-api/app.py", 10, 10)
        self.assertEqual(first, finding_fingerprint("./orders-api/app.py", 10, 10))
        self.assertNotEqual(first, finding_fingerprint("orders-api/app.py", 11, 11))
        self.assertNotEqual(first, finding_fingerprint("diag-svc/app.py", 10, 10))

    def test_sink_node_id_uses_fingerprint_and_class(self) -> None:
        key = finding_fingerprint("orders-api/app.py", 10, 10)
        self.assertEqual(sink_node_id(key, "SQLi"), f"sink:{key}:sqli")


class CollectorCoordinateTests(unittest.TestCase):
    """Collector tests for canonical coordinates, SARIF mapping, and identity."""

    def _config(self, repo_root: Path, location: Path, repo_paths: list[str]) -> DataSourceConfig:
        return DataSourceConfig(
            source_id="src-code",
            layer=ControlLayer.CODE,
            provider="semgrep-sarif",
            mode=ConnectorMode.OFFLINE_SNAPSHOT,
            location=str(location),
            options={"repo_paths": repo_paths},
        )

    def test_sarif_uri_is_mapped_into_canonical_space(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir()
            (repo / "app.py").write_text("def handler():\n    return 1\n", encoding="utf-8")
            sarif_dir = root / "sources"
            sarif_dir.mkdir()
            doc = {
                "runs": [
                    {
                        "tool": {"driver": {"rules": []}},
                        "results": [
                            {
                                "ruleId": "python.lang.security.audit.formatted-sql-query",
                                "message": {"text": "formatted SQL"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "src/app.py"},
                                            "region": {"startLine": 2},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
            (sarif_dir / "scan.sarif.json").write_text(json.dumps(doc), encoding="utf-8")

            nodes, _ = CodeCollector().collect(
                self._config(root, sarif_dir, [str(repo)]), project_id="p"
            )
            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(len(sinks), 1)
            self.assertEqual(sinks[0].attributes["file"], "orders-api/src/app.py")
            self.assertTrue(sinks[0].attributes["finding_key"])

    def test_same_file_name_in_two_repositories_stays_separate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "orders-api"
            second = root / "diag-svc"
            (first / ".wallfacer" / "sarif").mkdir(parents=True)
            (second / ".wallfacer" / "sarif").mkdir(parents=True)
            for repo, rule in ((first, "sql-rule-one"), (second, "sql-rule-two")):
                (repo / ".wallfacer" / "sarif" / "scan.sarif.json").write_text(
                    json.dumps(
                        {
                            "runs": [
                                {
                                    "results": [
                                        {
                                            "ruleId": rule,
                                            "message": {"text": "SQLi"},
                                            "locations": [
                                                {
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": f"{repo.name}/app.py"
                                                        },
                                                        "region": {"startLine": 3},
                                                    }
                                                }
                                            ],
                                        }
                                    ]
                                }
                            ]
                        }
                    ),
                    encoding="utf-8",
                )
            nodes, _ = CodeCollector().collect(
                self._config(root, root, [str(first), str(second)]), project_id="p"
            )
            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            files = {str(s.attributes["file"]) for s in sinks}
            self.assertEqual(files, {"orders-api/app.py", "diag-svc/app.py"})
            self.assertEqual(len({s.node_id for s in sinks}), 2)

    def test_unparsable_files_are_reported_not_silently_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir()
            (repo / "broken.py").write_text("def handler(:\n    return 1\n", encoding="utf-8")
            collector = CodeCollector()
            collector.collect(self._config(root, root, [str(repo)]), project_id="p")
            self.assertEqual(len(collector.unparsed_files), 1)
            self.assertEqual(collector.unparsed_files[0][0], "orders-api/broken.py")
            self.assertIn("SyntaxError", collector.unparsed_files[0][1])

    def test_pep701_fstring_is_only_analysed_by_modern_interpreters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir()
            (repo / "modern.py").write_text(
                "def handler(data):\n    return f'value {data['key']}'\n", encoding="utf-8"
            )
            collector = CodeCollector()
            collector.collect(self._config(root, root, [str(repo)]), project_id="p")
            if sys.version_info >= (3, 12):
                self.assertEqual(collector.unparsed_files, [])
            else:
                # Before PEP 701 the file is a syntax error and must surface as a blind spot.
                self.assertEqual(len(collector.unparsed_files), 1)
                self.assertIn("SyntaxError", collector.unparsed_files[0][1])

    def test_ast_and_sarif_at_same_location_share_one_sink_node(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir()
            (repo / "app.py").write_text(
                "def handler():\n"
                "    import os\n"
                "    os.system(command)\n",
                encoding="utf-8",
            )
            sarif_dir = root / "sources"
            sarif_dir.mkdir()
            doc = {
                "runs": [
                    {
                        "tool": {"driver": {"rules": []}},
                        "results": [
                            {
                                "ruleId": "python.lang.security.audit.dangerous-subprocess-use",
                                "message": {"text": "Detected use of os.system"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "app.py"},
                                            "region": {"startLine": 3},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
            (sarif_dir / "scan.sarif.json").write_text(json.dumps(doc), encoding="utf-8")

            nodes, _ = CodeCollector().collect(
                self._config(root, sarif_dir, [str(repo)]), project_id="p"
            )
            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(len(sinks), 1, [s.node_id for s in sinks])
            self.assertEqual(sinks[0].attributes["file"], "orders-api/app.py")

    def test_absolute_sarif_uri_still_binds_endpoint_calls_edge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir()
            app_file = repo / "app.py"
            app_file.write_text(
                "@app.get('/items')\n"
                "def get_items(cmd):\n"
                "    import os\n"
                "    return os.system(cmd)\n",
                encoding="utf-8",
            )
            sarif = root / "semgrep.sarif.json"
            sarif.write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "tool": {"driver": {"name": "Semgrep OSS", "rules": []}},
                                "results": [
                                    {
                                        "ruleId": "python.lang.security.audit.dangerous-subprocess-use",
                                        "message": {"text": "Detected os.system"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": str(app_file)},
                                                    "region": {"startLine": 4},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            nodes, edges = CodeCollector().collect(
                self._config(root, sarif, [str(repo)]), project_id="p"
            )
            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(len(sinks), 1)
            self.assertEqual(sinks[0].attributes["file"], "orders-api/app.py")
            calls = [e for e in edges if e.relation == RelationType.CALLS]
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0].source_id, "ep:get:/items")
            self.assertEqual(calls[0].target_id, sinks[0].node_id)


class AgentToolCoordinateTests(unittest.TestCase):
    """Agent tools must speak the same canonical coordinate space as the collector."""

    def test_display_path_always_includes_the_repository_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir()
            target = repo / "app.py"
            target.write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(display_path(target, repo), "orders-api/app.py")
            self.assertEqual(display_path(repo, repo), "orders-api")

    def test_tools_list_and_read_canonical_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "orders-api"
            repo.mkdir()
            (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            listed = ListWorkspaceFilesTool(root, allowed_roots=[repo]).execute({})
            self.assertEqual(listed["files"], ["orders-api/app.py"])
            read = ReadCodeContextTool(root, RegexRedactor(), allowed_roots=[repo]).execute(
                {"path": "orders-api/app.py"}
            )
            self.assertEqual(read["path"], "orders-api/app.py")
            self.assertIn("VALUE", read["content"])


class ConfinedFileSecretSymlinkTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_symlink_to_secret_env_is_blocked_in_iter_confined_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / ".env.local"
            secret.write_text("OPENAI_API_KEY=stub-secret-aaa\n", encoding="utf-8")
            alias = root / "config-link.txt"
            os.symlink(secret, alias)
            (root / "safe.py").write_text("print('ok')\n", encoding="utf-8")

            roots = normalize_roots(root)
            listed = [rel for _p, rel in iter_confined_files(roots)]
            self.assertNotIn("config-link.txt", " ".join(listed))
            self.assertTrue(any(item.endswith("/safe.py") for item in listed))

            list_tool = ListWorkspaceFilesTool(root)
            files_res = list_tool.execute({})
            self.assertFalse(any("config-link.txt" in p for p in files_res["files"]))

            search_tool = SearchCodeTool(root, RegexRedactor())
            search_res = search_tool.execute({"pattern": "stub-secret-aaa"})
            self.assertEqual(search_res["count"], 0)


class CanonicalPathTraversalTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_paths_reject_traversal_segments(self) -> None:
        self.assertEqual(normalize_rel_path("../../etc/passwd"), "")
        self.assertEqual(normalize_rel_path("%2e%2e/%2e%2e/etc/passwd"), "")
        self.assertEqual(canonical_path("myrepo", "../../etc/passwd"), "myrepo")


class CanonicalUriNormalizationTests(unittest.TestCase):
    """URI canonicalization and relative path normalization primitives."""

    def test_canonicalize_uri_and_normalize_rel_path(self) -> None:
        self.assertEqual(
            canonicalize_uri("file://localhost/repo-a/src/../app.py", ["repo-a"], []),
            "repo-a/app.py",
        )
        self.assertEqual(normalize_rel_path("./src//sub/../app.py"), "src/app.py")


if __name__ == "__main__":
    unittest.main()
