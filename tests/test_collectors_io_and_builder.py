"""Unit tests for shared collector I/O primitives and CodeGraphBuilder IR."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors._io import (
    FileTooLargeError,
    discover_files,
    discover_labeled_files,
    is_excluded_rel_path,
    safe_read_json,
    safe_read_text,
)
from wallfacer.collectors.code_builder import (
    CodeGraphBuilder,
    RawCall,
    RawEndpoint,
    RawSink,
    sinks_in_range,
)
from wallfacer.models import ControlLayer, NodeType, RelationType, SecurityNode


class CollectorIoTests(unittest.TestCase):
    def test_is_excluded_rel_path(self) -> None:
        self.assertTrue(is_excluded_rel_path(("node_modules", "pkg", "index.js")))
        self.assertTrue(is_excluded_rel_path(("src", ".git", "config")))
        self.assertTrue(is_excluded_rel_path(("__pycache__", "mod.py")))
        self.assertFalse(is_excluded_rel_path(("src", "app.py")))
        # Final filename matching an excluded dir name is not pruned as a parent dir.
        self.assertFalse(is_excluded_rel_path(("src", "build")))

    def test_discover_files_prunes_excluded_dirs_and_rejects_escaping_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()

            good_b = root / "b.py"
            good_a = root / "src" / "a.py"
            good_a.parent.mkdir(parents=True)
            good_b.write_text("# b\n", encoding="utf-8")
            good_a.write_text("# a\n", encoding="utf-8")

            # Excluded directories
            for excluded in (".git", "node_modules", "__pycache__"):
                ex_file = root / excluded / "ignored.py"
                ex_file.parent.mkdir(parents=True)
                ex_file.write_text("# ignored\n", encoding="utf-8")

            # Escaping symlinks (file and directory)
            secret_file = outside / "secret.py"
            secret_file.write_text("# secret\n", encoding="utf-8")
            (root / "escape.py").symlink_to(secret_file)
            (root / "escape_dir").symlink_to(outside)

            # In-root symlink to an existing in-root file is deduplicated by resolved path
            (root / "alias_b.py").symlink_to(good_b)

            found = discover_files([root], suffixes=(".py",))
            self.assertEqual([p.resolve() for p in found], [good_b.resolve(), good_a.resolve()])

            labeled = discover_labeled_files([root], suffixes=(".py",))
            self.assertEqual(
                labeled,
                [
                    (good_b.resolve(), "repo/b.py"),
                    (good_a.resolve(), "repo/src/a.py"),
                ],
            )

    def test_discover_files_single_file_root_and_suffix_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "main.py"
            txt_file = Path(tmp) / "notes.txt"
            py_file.write_text("x = 1\n", encoding="utf-8")
            txt_file.write_text("hi\n", encoding="utf-8")

            self.assertEqual(
                discover_files([txt_file], suffixes=(".py",), match_single_file_suffix=True),
                [],
            )
            self.assertEqual(
                discover_files([txt_file], suffixes=(".py",), match_single_file_suffix=False),
                [txt_file],
            )
            self.assertEqual(
                discover_labeled_files([py_file, txt_file], suffixes=(".py",)),
                [(py_file.resolve(), "main.py")],
            )

    def test_safe_read_text_and_json_enforce_limits_and_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()

            payload_path = root / "data.json"
            payload = {"ok": True, "count": 3}
            payload_path.write_text(json.dumps(payload), encoding="utf-8")

            self.assertEqual(safe_read_json(payload_path, root=root), payload)

            with self.assertRaises(FileTooLargeError):
                safe_read_text(payload_path, max_bytes=4)

            escaped = outside / "other.json"
            escaped.write_text("{}", encoding="utf-8")
            with self.assertRaises(PermissionError):
                safe_read_text(escaped, root=root)


class CodeGraphBuilderTests(unittest.TestCase):
    def test_add_sink_clusters_by_file_and_rule_unless_explicit(self) -> None:
        builder = CodeGraphBuilder("proj-1")
        first = builder.add_sink(
            RawSink(
                sink_id="sink:1",
                rule_id="sqli.rule",
                name="SQLi",
                vuln_type="sqli",
                vuln_type_raw="sqli",
                file="repo/app.py",
                line=20,
                end_line=20,
                finding_key="fk-1",
                message="sql injection",
                source_name="sarif:test.sarif",
                service="api",
                route_hint="/app.py",
            )
        )
        merged = builder.add_sink(
            RawSink(
                sink_id="sink:2",
                rule_id="sqli.rule",
                name="SQLi",
                vuln_type="sqli",
                vuln_type_raw="sqli",
                file="repo/app.py",
                line=10,
                end_line=10,
                finding_key="fk-2",
                message="sql injection",
                source_name="sarif:test.sarif",
            )
        )
        explicit = builder.add_sink(
            RawSink(
                sink_id="sink:explicit",
                rule_id="sqli.rule",
                name="SQLi explicit",
                vuln_type="sqli",
                vuln_type_raw="sqli",
                file="repo/app.py",
                line=30,
                end_line=30,
                finding_key="fk-3",
                message="explicit finding",
                source_name="sarif:test.sarif",
                explicit_node_id=True,
                is_template_noise=True,
            )
        )

        self.assertIsNotNone(first)
        self.assertIsNone(merged)
        self.assertIsNotNone(explicit)

        nodes, edges = builder.build()
        sink_nodes = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
        vuln_nodes = [n for n in nodes if n.node_type == NodeType.VULNERABILITY]
        self.assertEqual(len(sink_nodes), 2)
        self.assertEqual(len(vuln_nodes), 2)
        self.assertEqual(len(edges), 2)
        self.assertEqual(edges[0].relation, RelationType.HAS_VULNERABILITY)

        clustered = next(n for n in sink_nodes if n.node_id == "sink:1")
        self.assertEqual(clustered.attributes["occurrence_count"], 2)
        self.assertEqual(clustered.attributes["lines"], [10, 20])
        self.assertEqual(clustered.attributes["route_hint"], "/app.py")

        explicit_node = next(n for n in sink_nodes if n.node_id == "sink:explicit")
        self.assertTrue(explicit_node.attributes["is_template_noise"])

    def test_add_endpoint_disambiguates_dedupes_auth_and_calls_and_respects_flags(self) -> None:
        builder = CodeGraphBuilder("proj-1")
        ep1 = builder.add_endpoint(
            RawEndpoint(
                method="GET",
                path="/orders",
                file="repo/a.py",
                line=10,
                source_name="test-extractor",
                attributes={"method": "GET", "path": "/orders", "origin": "use"},
                auth_middlewares=("AuthGuard", "AuthGuard"),
                calls=(
                    RawCall("sink:1", "test-extractor", "repo/a.py:12", "calls sink 1"),
                    RawCall("sink:1", "test-extractor", "repo/a.py:12", "duplicate call"),
                ),
            )
        )
        ep2 = builder.add_endpoint(
            RawEndpoint(
                method="GET",
                path="/orders",
                file="repo/b.py",
                line=25,
                source_name="test-extractor",
                attributes={"method": "GET", "path": "/orders", "origin": "route"},
                evidence_summary="route declared",
                auth_middlewares=("AuthGuard",),
                calls=(RawCall("sink:2", "test-extractor", "repo/b.py:27", "calls sink 2"),),
            )
        )
        # Disambiguated ep ID collision with skip_duplicate_ep_id=True returns None
        ep_dup_skipped = builder.add_endpoint(
            RawEndpoint(
                method="GET",
                path="/orders",
                file="repo/b.py",
                line=25,
                source_name="test-extractor",
                attributes={"method": "GET", "path": "/orders"},
                skip_duplicate_ep_id=True,
            )
        )
        # prefer_override=False leaves existing node attributes intact
        builder.add_endpoint(
            RawEndpoint(
                method="POST",
                path="/items",
                file="repo/c.py",
                line=1,
                source_name="test-extractor",
                attributes={"tag": "first"},
                prefer_override=False,
            )
        )

        self.assertEqual(ep1, "ep:get:/orders")
        self.assertEqual(ep2, "ep:get:/orders@repo/b.py:25")
        self.assertIsNone(ep_dup_skipped)

        nodes, edges = builder.build()
        auth_nodes = [n for n in nodes if n.node_type == NodeType.AUTH_MIDDLEWARE]
        ep_nodes = [n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT]
        self.assertEqual(len(auth_nodes), 1)
        self.assertEqual(len(ep_nodes), 3)

        guarded = [e for e in edges if e.relation == RelationType.GUARDED_BY_AUTH]
        calls = [e for e in edges if e.relation == RelationType.CALLS]
        self.assertEqual(len(guarded), 2)
        self.assertEqual(len(calls), 2)

        ep2_node = next(n for n in ep_nodes if n.node_id == "ep:get:/orders@repo/b.py:25")
        self.assertEqual(len(ep2_node.evidence), 1)

    def test_sinks_in_range_matches_canonical_inclusive_bounds(self) -> None:
        s1 = SecurityNode("s1", NodeType.CODE_SINK, ControlLayer.CODE, "s1", {}, "proj-1")
        s2 = SecurityNode("s2", NodeType.CODE_SINK, ControlLayer.CODE, "s2", {}, "proj-1")
        s3 = SecurityNode("s3", NodeType.CODE_SINK, ControlLayer.CODE, "s3", {}, "proj-1")
        sinks = [
            (s1, "repo/app.py", 10),
            (s2, "repo/app.py", 20),
            (s3, "other/app.py", 15),
        ]
        matched = sinks_in_range("repo/app.py", 10, 20, sinks)
        self.assertEqual([item[0].node_id for item in matched], ["s1", "s2"])


if __name__ == "__main__":
    unittest.main()
