"""Unit and CodeCollector integration tests for the Go static extractor (M8)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.code_go import (
    GoEndpointExtractor,
    extract_go_functions,
    extract_go_routes,
)
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    RelationType,
    SecurityNode,
)


def _make_sink(node_id: str, file_path: str, line: int) -> tuple[SecurityNode, str, int]:
    node = SecurityNode(
        node_id=node_id,
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name=node_id,
        attributes={"file": file_path, "line": line, "vuln_type": "SQLi"},
        project_id="test",
    )
    return (node, file_path, line)


class GoExtractorUnitTests(unittest.TestCase):
    def test_gin_nested_groups_and_middleware_inheritance(self) -> None:
        src = """\
package main

import "github.com/gin-gonic/gin"

func setupRouter(h *OrderHandler) *gin.Engine {
    r := gin.Default()
    r.GET("/health", healthCheck)
    api := r.Group("/api/v1", AuthRequired())
    api.GET("/orders/:id", h.GetOrder)
    admin := api.Group("/admin")
    admin.Use(RequireRole("admin"))
    admin.DELETE("/orders/:id", h.DeleteOrder)
    return r
}
"""
        routes = extract_go_routes(src, "go-app/router.go")
        by_path = {(r.method, r.path): r for r in routes}

        self.assertIn(("GET", "/health"), by_path)
        self.assertFalse(by_path[("GET", "/health")].auth_required)

        get_order = by_path[("GET", "/api/v1/orders/:id")]
        self.assertEqual(get_order.framework, "gin")
        self.assertTrue(get_order.auth_required)
        self.assertEqual(get_order.auth_middlewares, ("AuthRequired",))
        self.assertEqual(get_order.path_params, ("id",))

        del_order = by_path[("DELETE", "/api/v1/admin/orders/:id")]
        self.assertTrue(del_order.auth_required)
        self.assertEqual(del_order.auth_middlewares, ("AuthRequired", "RequireRole"))

    def test_echo_post_handler_middleware(self) -> None:
        src = """\
package main

import "github.com/labstack/echo/v4"

func register(e *echo.Echo, h *ItemHandler) {
    e.GET("/items/:itemId", h.GetItem, JWTAuth)
}
"""
        routes = extract_go_routes(src, "echo-app/main.go")
        self.assertEqual(len(routes), 1)
        route = routes[0]
        self.assertEqual(route.framework, "echo")
        self.assertEqual(route.handler, "h.GetItem")
        self.assertTrue(route.auth_required)
        self.assertEqual(route.auth_middlewares, ("JWTAuth",))
        self.assertEqual(route.path_params, ("itemId",))

    def test_chi_scoped_route_and_with_middleware(self) -> None:
        src = """\
package main

import "github.com/go-chi/chi/v5"

func routes(r chi.Router, h *Handler) {
    r.Route("/api", func(sub chi.Router) {
        sub.Use(VerifyToken)
        sub.Get("/orders/{orderId}", h.GetOrder)
    })
    r.With(AuthGuard).Post("/admin/reset", h.Reset)
    r.Get("/public/ping", h.Ping)
}
"""
        routes = extract_go_routes(src, "chi-app/routes.go")
        by_key = {(r.method, r.path): r for r in routes}

        get_order = by_key[("GET", "/api/orders/{orderId}")]
        self.assertEqual(get_order.framework, "chi")
        self.assertTrue(get_order.auth_required)
        self.assertEqual(get_order.auth_middlewares, ("VerifyToken",))
        self.assertEqual(get_order.path_params, ("orderId",))

        reset = by_key[("POST", "/admin/reset")]
        self.assertTrue(reset.auth_required)
        self.assertEqual(reset.auth_middlewares, ("AuthGuard",))

        ping = by_key[("GET", "/public/ping")]
        self.assertFalse(ping.auth_required)

    def test_net_http_go122_method_prefix_and_wrapped_handler(self) -> None:
        src = """\
package main

import "net/http"

func main() {
    mux := http.NewServeMux()
    mux.HandleFunc("GET /users/{id}", getUser)
    http.Handle("/secret", AuthMiddleware(http.HandlerFunc(secretView)))
}
"""
        routes = extract_go_routes(src, "std-app/main.go")
        by_key = {(r.method, r.path): r for r in routes}

        get_user = by_key[("GET", "/users/{id}")]
        self.assertEqual(get_user.framework, "net_http")
        self.assertEqual(get_user.handler, "getUser")
        self.assertEqual(get_user.path_params, ("id",))
        self.assertFalse(get_user.auth_required)

        secret = by_key[("ANY", "/secret")]
        self.assertEqual(secret.handler, "secretView")
        self.assertTrue(secret.auth_required)
        self.assertEqual(secret.auth_middlewares, ("AuthMiddleware",))

    def test_direct_and_one_hop_helper_sink_binding_and_params(self) -> None:
        router_src = """\
package orders

import "github.com/gin-gonic/gin"

func Register(r *gin.Engine, h *OrderHandler) {
    api := r.Group("/api", JWTAuth())
    api.GET("/orders/:id", h.GetOrder)
}
"""
        handler_src = """\
package orders

import "github.com/gin-gonic/gin"

type OrderHandler struct{}

func (h *OrderHandler) GetOrder(c *gin.Context) {
    id := c.Param("id")
    q := c.Query("filter")
    tok := c.GetHeader("X-Trace")
    _ = tok
    runQuery(id, q)
}

func runQuery(id string, q string) {
    db.Raw("SELECT * FROM orders WHERE id = " + id + q)
}
"""
        fns = extract_go_functions(handler_src, "orders-svc/handler.go")
        self.assertEqual([f.qualified_name for f in fns], ["OrderHandler.GetOrder", "runQuery"])

        # Sink lives inside 1-hop helper runQuery at line 16
        sink_tuple = _make_sink("sink:sqli:1", "orders-svc/handler.go", 16)
        extractor = GoEndpointExtractor()
        nodes, edges = extractor.extract(
            {
                "orders-svc/router.go": router_src,
                "orders-svc/handler.go": handler_src,
            },
            [sink_tuple],
            service="orders-svc",
            project_id="proj-go",
        )

        ep_nodes = [n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT]
        self.assertEqual(len(ep_nodes), 1)
        ep = ep_nodes[0]
        self.assertEqual(ep.node_id, "ep:get:/api/orders/:id")
        self.assertTrue(ep.attributes["auth_required"])
        self.assertEqual(ep.attributes["path_params"], ["id"])
        self.assertEqual(ep.attributes["query_params"], ["filter"])
        self.assertEqual(ep.attributes["header_params"], ["X-Trace"])

        calls_edges = [e for e in edges if e.relation == RelationType.CALLS]
        self.assertEqual(len(calls_edges), 1)
        self.assertEqual(calls_edges[0].source_id, "ep:get:/api/orders/:id")
        self.assertEqual(calls_edges[0].target_id, "sink:sqli:1")

        auth_edges = [e for e in edges if e.relation == RelationType.GUARDED_BY_AUTH]
        self.assertEqual(len(auth_edges), 1)
        self.assertEqual(auth_edges[0].target_id, "auth:JWTAuth")

    def test_code_collector_end_to_end_go_repo_with_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "go-orders"
            repo.mkdir()
            (repo / "main.go").write_text(
                """\
package main

import "github.com/gin-gonic/gin"

func main() {
    r := gin.Default()
    r.GET("/search", searchOrders)
}

func searchOrders(c *gin.Context) {
    q := c.Query("q")
    db.Raw("SELECT * FROM orders WHERE name = '" + q + "'")
}
""",
                encoding="utf-8",
            )
            sarif_path = repo / "findings.sarif"
            sarif_path.write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "semgrep"}},
                                "results": [
                                    {
                                        "ruleId": "go.lang.security.audit.database.string-formatted-query",
                                        "message": {"text": "SQL injection in Raw query"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "go-orders/main.go"},
                                                    "region": {"startLine": 12},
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

            collector = CodeCollector()
            cfg = DataSourceConfig(
                source_id="code-go",
                layer=ControlLayer.CODE,
                provider="local_repo",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=str(repo),
                options={
                    "repo_paths": [str(repo)],
                    "sarif_paths": [str(sarif_path)],
                    "service": "go-orders",
                },
            )
            nodes, edges = collector.collect(cfg, project_id="proj-go")
            ep_ids = {n.node_id for n in nodes if n.node_type == NodeType.CODE_ENDPOINT}
            self.assertIn("ep:get:/search", ep_ids)
            calls = [
                e for e in edges if e.relation == RelationType.CALLS and e.source_id == "ep:get:/search"
            ]
            self.assertEqual(len(calls), 1)

    def test_cross_file_group_prefix_and_multiline_use_middleware(self) -> None:
        v1_src = """package v1

import "github.com/labstack/echo/v4"

func (s *APIV1Service) Register(rootGroup *echo.Group) {
    publicGroup := rootGroup.Group("/o")
    publicGroup.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
        return JWTMiddleware(s, next, s.Secret)
    })
    s.registerGetterPublicRoutes(publicGroup)
}
"""
        getter_src = """package v1

import "github.com/labstack/echo/v4"

func (*APIV1Service) registerGetterPublicRoutes(g *echo.Group) {
    g.GET("/get/image", GetImage)
}

func GetImage(c echo.Context) error {
    urlStr := c.QueryParam("url")
    _ = urlStr
    return nil
}
"""
        extractor = GoEndpointExtractor()
        nodes, edges = extractor.extract(
            {"api/v1/v1.go": v1_src, "api/v1/http_getter.go": getter_src},
            sinks=[],
            service="memos",
            project_id="proj-memos",
        )
        ep_by_id = {n.node_id: n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT}
        self.assertIn("ep:get:/o/get/image", ep_by_id)
        ep = ep_by_id["ep:get:/o/get/image"]
        self.assertTrue(ep.attributes.get("auth_required"))
        self.assertIn("JWTMiddleware", ep.attributes.get("auth_middlewares", []))
        self.assertIn("url", ep.attributes.get("query_params", []))
        self.assertTrue(any(n.node_type == NodeType.AUTH_MIDDLEWARE for n in nodes))
        self.assertTrue(any(e.source_id == "ep:get:/o/get/image" for e in edges))


class GoCrossPackageHelperTests(unittest.TestCase):
    """A sink inside a helper of another package must stay reachable."""

    ROUTER = """package v1

import "github.com/labstack/echo/v4"

func Register(g *echo.Group) {
	g.GET("/image", GetImage)
}
"""

    HANDLER = """package v1

import (
	"github.com/labstack/echo/v4"

	getter "example.com/project/plugin/http-getter"
)

func GetImage(c echo.Context) error {
	urlStr := c.QueryParam("url")
	image, err := getter.GetImage(urlStr)
	_ = image
	return err
}
"""

    HELPER = """package getter

import "net/http"

func GetImage(urlStr string) ([]byte, error) {
	response, err := http.Get(urlStr)
	if err != nil {
		return nil, err
	}
	return response.Body, nil
}
"""

    def _extract(self, sources: dict[str, str], sink_line: int = 6):
        sink = SecurityNode(
            node_id="sink:helper:ssrf",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="SSRF sink",
            attributes={"file": "plugin/http-getter/image.go", "line": sink_line},
            project_id="test",
        )
        return GoEndpointExtractor().extract(
            sources,
            sinks=[(sink, "plugin/http-getter/image.go", sink_line)],
            service="memos",
            project_id="proj-memos",
        )

    def test_sink_inside_an_imported_package_helper_is_linked(self) -> None:
        nodes, edges = self._extract(
            {
                "api/v1/router.go": self.ROUTER,
                "api/v1/http_getter.go": self.HANDLER,
                "plugin/http-getter/image.go": self.HELPER,
            }
        )
        ep_ids = {n.node_id for n in nodes if n.node_type == NodeType.CODE_ENDPOINT}
        self.assertIn("ep:get:/image", ep_ids)
        calls = [
            e
            for e in edges
            if e.relation == RelationType.CALLS and e.source_id == "ep:get:/image"
        ]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].target_id, "sink:helper:ssrf")
        self.assertIn("plugin/http-getter/image.go:6", calls[0].evidence[0].location)

    def test_unresolvable_qualifier_never_links_a_helper(self) -> None:
        handler = self.HANDLER.replace("getter.GetImage(urlStr)", "unknownpkg.Fetch(urlStr)")
        nodes, edges = self._extract(
            {
                "api/v1/router.go": self.ROUTER,
                "api/v1/http_getter.go": handler,
                "plugin/http-getter/image.go": self.HELPER,
            }
        )
        calls = [
            e
            for e in edges
            if e.relation == RelationType.CALLS and e.source_id == "ep:get:/image"
        ]
        self.assertEqual(calls, [])

    def test_same_named_function_of_another_package_is_not_linked(self) -> None:
        other_helper = self.HELPER.replace("package getter", "package other")
        nodes, edges = self._extract(
            {
                "api/v1/router.go": self.ROUTER,
                "api/v1/http_getter.go": self.HANDLER,
                "plugin/http-getter/image.go": self.HELPER,
                "plugin/other/image.go": other_helper,
            }
        )
        calls = [
            e
            for e in edges
            if e.relation == RelationType.CALLS and e.source_id == "ep:get:/image"
        ]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].target_id, "sink:helper:ssrf")

    def test_external_imports_never_link_same_named_local_packages_or_methods(self) -> None:
        handler = """package v1

import (
\t"net/http"

\t"github.com/ext/util"
\t"github.com/labstack/echo/v4"
)

type Service struct{}

func (s *Service) Get(url string) {
\t_ = url
}

func GetImage(c echo.Context) error {
\turlStr := c.QueryParam("url")
\t_, _ = http.Get(urlStr)
\t_ = util.Fetch(urlStr)
\treturn nil
}
"""
        local_http = """package http

func Get(url string) {
\t_ = url
}
"""
        local_util = """package util

func Fetch(url string) {
\t_ = url
}
"""
        sinks = [
            _make_sink("sink:local:http", "internal/http/client.go", 4),
            _make_sink("sink:local:util", "pkg/util/helper.go", 4),
            _make_sink("sink:local:method", "api/v1/http_getter.go", 13),
        ]
        _, edges = GoEndpointExtractor().extract(
            {
                "api/v1/router.go": self.ROUTER,
                "api/v1/http_getter.go": handler,
                "internal/http/client.go": local_http,
                "pkg/util/helper.go": local_util,
            },
            sinks=sinks,
            service="memos",
            project_id="proj-memos",
        )
        calls = [
            e
            for e in edges
            if e.relation == RelationType.CALLS and e.source_id == "ep:get:/image"
        ]
        self.assertEqual(calls, [])

    def test_multiple_and_mixed_import_blocks_are_all_resolved(self) -> None:
        handler = """package v1

import "github.com/labstack/echo/v4"

import (
\t"fmt"
)

import (
\tgetter "example.com/project/plugin/http-getter"
)

func GetImage(c echo.Context) error {
\turlStr := c.QueryParam("url")
\t_ = fmt.Sprint(urlStr)
\timage, err := getter.GetImage(urlStr)
\t_ = image
\treturn err
}
"""
        _, edges = self._extract(
            {
                "api/v1/router.go": self.ROUTER,
                "api/v1/http_getter.go": handler,
                "plugin/http-getter/image.go": self.HELPER,
            }
        )
        calls = [
            e
            for e in edges
            if e.relation == RelationType.CALLS and e.source_id == "ep:get:/image"
        ]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].target_id, "sink:helper:ssrf")

    def test_same_package_receiver_method_helper_remains_linked(self) -> None:
        router = """package orders

import "github.com/gin-gonic/gin"

func Register(r *gin.Engine, h *OrderHandler) {
\tr.GET("/orders/:id", h.GetOrder)
}
"""
        handler = """package orders

import "github.com/gin-gonic/gin"

type OrderHandler struct{}

func (h *OrderHandler) GetOrder(c *gin.Context) {
\tid := c.Param("id")
\th.runQuery(id)
}

func (h *OrderHandler) runQuery(id string) {
\tdb.Raw("SELECT * FROM orders WHERE id = " + id)
}
"""
        _, edges = GoEndpointExtractor().extract(
            {
                "orders-svc/router.go": router,
                "orders-svc/handler.go": handler,
            },
            sinks=[_make_sink("sink:sqli:method", "orders-svc/handler.go", 13)],
            service="orders-svc",
            project_id="proj-go",
        )
        calls = [
            e
            for e in edges
            if e.relation == RelationType.CALLS and e.source_id == "ep:get:/orders/:id"
        ]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].target_id, "sink:sqli:method")

    def test_macaron_nested_groups_cross_file_delegates_and_trailing_auth(self) -> None:
        web_go = """package cmd

import (
\t"gopkg.in/macaron.v1"
\tapiv1 "example.com/app/internal/route/api/v1"
\tlfs "example.com/app/internal/route/lfs"
)

func runWeb() {
\tm := macaron.Classic()
\treqSignIn := toggleSignIn(true)
\tignSignIn := toggleSignIn(false)
\treqSignOut := toggleSignOut(true)

\tm.Group("", func() {
\t\tm.Get("/", ignSignIn, Home)
\t\tm.Group("/user/settings", func() {
\t\t\tm.Get("", Settings)
\t\t\tm.Post("/password", ChangePassword)
\t\t}, reqSignIn, func(c *Context) {
\t\t\tc.Data["PageIsUserSettings"] = true
\t\t})
\t\tm.Group("/user/login", func() {
\t\t\tm.Post("", LoginPost)
\t\t}, reqSignOut)
\t\tm.Group("/api", func() {
\t\t\tapiv1.RegisterRoutes(m)
\t\t}, ignSignIn)
\t}, session.Sessioner(session.Options{}))

\tm.Group("/:username/:reponame", func() {
\t\tm.Group("/info/lfs", func() {
\t\t\tlfs.RegisterRoutes(m.Router)
\t\t})
\t})
}
"""
        api_go = """package v1

import "gopkg.in/macaron.v1"

func RegisterRoutes(m *macaron.Macaron) {
\tm.Group("/v1", func() {
\t\tm.Post("/markdown", Markdown)
\t\tm.Group("/admin", func() {
\t\t\tm.Delete("/users/:id", DeleteUser)
\t\t}, reqAdmin())
\t})
}
"""
        lfs_go = """package lfs

import "gopkg.in/macaron.v1"

func RegisterRoutes(r *macaron.Router) {
\tr.Post("/objects/batch", Batch)
}
"""
        nodes, edges = GoEndpointExtractor().extract(
            {
                "internal/cmd/web.go": web_go,
                "internal/route/api/v1/api.go": api_go,
                "internal/route/lfs/lfs.go": lfs_go,
            },
            sinks=[],
            service="gogs",
            project_id="proj-macaron",
        )
        ep_by_id = {n.node_id: n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT}
        self.assertIn("ep:post:/api/v1/markdown", ep_by_id)
        self.assertNotIn("ep:post:/markdown", ep_by_id)
        self.assertIn("ep:delete:/api/v1/admin/users/:id", ep_by_id)
        self.assertIn("ep:post:/:username/:reponame/info/lfs/objects/batch", ep_by_id)
        self.assertIn("ep:get:/user/settings", ep_by_id)
        self.assertIn("ep:post:/user/settings/password", ep_by_id)
        self.assertIn("ep:post:/user/login", ep_by_id)

        # Trailing group auth guards propagate, while ignSignIn / reqSignOut / Sessioner do not
        self.assertFalse(ep_by_id["ep:get:/"].attributes["auth_required"])
        self.assertFalse(ep_by_id["ep:post:/user/login"].attributes["auth_required"])
        self.assertFalse(ep_by_id["ep:post:/api/v1/markdown"].attributes["auth_required"])
        self.assertTrue(ep_by_id["ep:get:/user/settings"].attributes["auth_required"])
        self.assertIn("reqSignIn", ep_by_id["ep:get:/user/settings"].attributes["auth_middlewares"])
        self.assertTrue(ep_by_id["ep:delete:/api/v1/admin/users/:id"].attributes["auth_required"])
        self.assertIn("reqAdmin", ep_by_id["ep:delete:/api/v1/admin/users/:id"].attributes["auth_middlewares"])

        guarded_sources = {e.source_id for e in edges if e.relation == RelationType.GUARDED_BY_AUTH}
        self.assertIn("ep:get:/user/settings", guarded_sources)
        self.assertIn("ep:delete:/api/v1/admin/users/:id", guarded_sources)
        self.assertNotIn("ep:get:/", guarded_sources)

    def test_colliding_routes_are_disambiguated_and_in_handler_guards_detected(self) -> None:
        code = """package main

import "github.com/gin-gonic/gin"

func Register(r *gin.Engine) {
\tr.GET("/items", PublicList)
\tr.GET("/items", AdminList)
}

func PublicList(c *gin.Context) {
\tif c.IsLogged {
\t\tc.Set("extra", true)
\t}
\tc.String(200, "ok")
}

func AdminList(c *gin.Context) {
\tif !c.IsLogged || !c.User.IsAdmin {
\t\tc.Status(403)
\t\treturn
\t}
\tc.String(200, "admin")
}
"""
        nodes, edges = GoEndpointExtractor().extract(
            {"main.go": code},
            sinks=[],
            service="svc",
            project_id="proj-go",
        )
        eps = [n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT]
        self.assertEqual(len(eps), 2)
        by_handler = {n.attributes["handler"]: n for n in eps}
        self.assertEqual(by_handler["PublicList"].node_id, "ep:get:/items")
        self.assertEqual(by_handler["AdminList"].node_id, "ep:get:/items@main.go:7")
        self.assertFalse(by_handler["PublicList"].attributes["auth_required"])
        self.assertTrue(by_handler["AdminList"].attributes["auth_required"])
        self.assertTrue(
            any(
                e.relation == RelationType.GUARDED_BY_AUTH
                and e.source_id == "ep:get:/items@main.go:7"
                for e in edges
            )
        )


if __name__ == "__main__":
    unittest.main()
