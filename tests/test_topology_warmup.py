"""Unit tests for PR-2 zero-token static topology warmup and Top-K mandatory review queue."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.deduction.topology_warmup import build_topology_warmup
from wallfacer.graph import SecurityGraph
from wallfacer.models import ControlLayer, NodeType, SecurityNode


class TestTopologyWarmup(unittest.TestCase):
    def test_jaxrs_high_fan_in_base_class_and_query_params(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src" / "main" / "java" / "com" / "acme" / "rest"
            src.mkdir(parents=True)

            (src / "BaseResource.java").write_text(
                "public abstract class BaseResource {\n"
                "    protected String resolveScope(String token) { return token; }\n"
                "}\n",
                encoding="utf-8",
            )
            for name in ("Alpha", "Beta", "Gamma", "Delta"):
                (src / f"{name}Resource.java").write_text(
                    f'@Path("/{name.lower()}")\n'
                    f"public class {name}Resource extends BaseResource {{\n"
                    "    @GET\n"
                    '    @Path("/list")\n'
                    '    public String list(@QueryParam("search") String q, @QueryParam("limit") int limit) { return ""; }\n'
                    "    @GET\n"
                    '    @Path("/{id}")\n'
                    '    public String get(@PathParam("id") String id, @QueryParam("ref") String ref) { return ""; }\n'
                    "}\n",
                    encoding="utf-8",
                )

            warmup = build_topology_warmup([root], SecurityGraph(), "demo")
            self.assertGreaterEqual(len(warmup.high_fan_in_helpers), 1)
            top = warmup.high_fan_in_helpers[0]
            self.assertEqual(top.symbol, "BaseResource")
            self.assertEqual(top.fan_in, 4)

            by_path = {(r.method, r.path): r for r in warmup.route_params}
            self.assertIn(("GET", "/alpha/list"), by_path)
            self.assertEqual(by_path[("GET", "/alpha/list")].query_params, ("search", "limit"))
            self.assertTrue(by_path[("GET", "/alpha/list")].is_search_or_list)
            self.assertIn(("GET", "/alpha/{id}"), by_path)
            self.assertIn("ref", by_path[("GET", "/alpha/{id}")].query_params)
            self.assertIn("id", by_path[("GET", "/alpha/{id}")].path_params)

            # Mandatory queue strictly bounded <= 5 and includes BaseResource
            self.assertLessEqual(len(warmup.mandatory_review_queue), 5)
            self.assertEqual(warmup.mandatory_review_queue[0].symbol, "BaseResource")
            self.assertEqual(warmup.mandatory_review_queue[0].kind, "high_fan_in_helper")

            # Compact hint JSON and zero hardcoded benchmark terms
            hint_json = json.dumps(warmup.to_hint_dict(), ensure_ascii=False).lower()
            for forbidden in ("teedy", "sismics", "shareid", "gettargetidlist"):
                self.assertNotIn(forbidden, hint_json)

    def test_python_and_js_fan_in_and_strict_queue_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "base.py").write_text("class BaseHandler:\n    pass\n", encoding="utf-8")
            for i in range(4):
                (root / f"h{i}.py").write_text(
                    f"class Handler{i}(BaseHandler):\n    pass\n", encoding="utf-8"
                )
            (root / "mw.js").write_text("export function authGuard(req, res, next) {}\n", encoding="utf-8")
            for i in range(3):
                (root / f"r{i}.js").write_text(
                    f"app.use(authGuard);\napp.get('/items{i}', (req, res) => req.query.filter);\n",
                    encoding="utf-8",
                )

            store = SecurityGraph()
            for i in range(10):
                store.upsert_node(
                    SecurityNode(
                        node_id=f"ep:r{i}",
                        project_id="p1",
                        node_type=NodeType.CODE_ENDPOINT,
                        layer=ControlLayer.CODE,
                        name=f"/api/r{i}",
                        attributes={
                            "path": f"/api/r{i}",
                            "method": "GET",
                            "file": f"r{i}.py",
                            "query_params": ["q"],
                        },
                    )
                )

            warmup = build_topology_warmup([root], store, "p1", max_mandatory_items=5, top_k_routes=6)
            helper_syms = {h.symbol for h in warmup.high_fan_in_helpers}
            self.assertIn("BaseHandler", helper_syms)
            self.assertIn("authGuard", helper_syms)
            self.assertLessEqual(len(warmup.mandatory_review_queue), 5)
            hint = warmup.to_hint_dict()
            self.assertLessEqual(len(hint.get("route_param_inventory", [])), 6)

    def test_multimodule_disambiguation_web_xml_prefix_and_trailing_dot(self) -> None:
        from wallfacer.deduction.topology_warmup import _clean_ref_tokens

        self.assertEqual(_clean_ref_tokens("Foo., Bar<T>, com.acme.Baz"), ["Bar", "Baz"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            android = root / "docs-android" / "app" / "src" / "main" / "java" / "com" / "acme"
            web = root / "docs-web" / "src" / "main" / "java" / "com" / "acme" / "rest"
            web_xml = root / "docs-web" / "src" / "main" / "webapp" / "WEB-INF"
            android.mkdir(parents=True)
            web.mkdir(parents=True)
            web_xml.mkdir(parents=True)
            (web_xml / "web.xml").write_text(
                "<servlet-mapping><url-pattern>/api/*</url-pattern></servlet-mapping>\n",
                encoding="utf-8",
            )
            (android / "BaseResource.java").write_text("public class BaseResource {}\n", encoding="utf-8")
            (web / "BaseResource.java").write_text("public abstract class BaseResource {}\n", encoding="utf-8")
            for i in range(4):
                (web / f"Item{i}Resource.java").write_text(
                    f'@Path("/item{i}")\npublic class Item{i}Resource extends BaseResource {{\n'
                    '    @GET\n    @Path("/list")\n'
                    '    public String list(@QueryParam("search") String q) { return ""; }\n}\n',
                    encoding="utf-8",
                )
            warmup = build_topology_warmup([root], SecurityGraph(), "mm")
            self.assertTrue(
                warmup.high_fan_in_helpers[0].file.endswith("docs-web/src/main/java/com/acme/rest/BaseResource.java")
            )
            self.assertEqual(warmup.high_fan_in_helpers[0].fan_in, 4)
            paths = {r.path for r in warmup.route_params}
            self.assertIn("/api/item0/list", paths)


if __name__ == "__main__":
    unittest.main()
