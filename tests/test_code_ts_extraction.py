"""Unit tests for white-box Express/TypeScript route, import, helper, and parameter extraction."""

from __future__ import annotations

import unittest

from wallfacer.collectors.code_ts import (
    collect_express_endpoints,
    extract_express_routes,
    extract_handler_functions,
    extract_handler_params,
)
from wallfacer.models import ControlLayer, NodeType, SecurityNode


def _make_sink(node_id: str, file: str, line: int) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name=node_id,
        attributes={"file": file, "line": line, "vuln_type": "path_traversal"},
        project_id="p1",
    )


class WhiteBoxTypeScriptExtractionTests(unittest.TestCase):
    def test_import_aware_handler_prevents_cross_file_collision(self) -> None:
        server_ts = """
        import * as twoFactorAuth from './routes/2fa'
        import { servePublicFiles } from './routes/fileServer'
        app.post('/rest/2fa/verify', twoFactorAuth.verify)
        app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
        """
        twofa_ts = """
        export function verify () {
          return (req, res) => {
            const code = req.body.totpToken
            res.json({ ok: Boolean(code) })
          }
        }
        """
        fileserver_ts = """
        export function servePublicFiles () {
          return ({ params }, res, next) => {
            const file = params.file
            verify(file, res, next)
          }
          function verify (file, res, next) {
            res.sendFile(path.resolve('ftp/', file))
          }
        }
        """
        routes = extract_express_routes(server_ts, "repo/server.ts")
        handlers = (
            extract_handler_functions(twofa_ts, "repo/routes/2fa.ts")
            + extract_handler_functions(fileserver_ts, "repo/routes/fileServer.ts")
        )
        ftp_sink = _make_sink("sink:ftp", "repo/routes/fileServer.ts", 8)
        nodes, edges = collect_express_endpoints(
            routes,
            handlers,
            [(ftp_sink, "repo/routes/fileServer.ts", 8)],
            service="svc",
            project_id="p1",
            source_texts={
                "repo/routes/2fa.ts": twofa_ts,
                "repo/routes/fileServer.ts": fileserver_ts,
            },
        )
        by_id = {n.node_id: n for n in nodes}
        self.assertIn("ep:post:/rest/2fa/verify", by_id)
        self.assertEqual(
            by_id["ep:post:/rest/2fa/verify"].attributes["handler_file"],
            "repo/routes/2fa.ts",
        )
        self.assertEqual(
            by_id["ep:post:/rest/2fa/verify"].attributes.get("body_params"),
            ["totpToken"],
        )
        self.assertIn("ep:get:/ftp/:file", by_id)
        ftp_ep = by_id["ep:get:/ftp/:file"]
        self.assertEqual(ftp_ep.attributes["handler_file"], "repo/routes/fileServer.ts")
        self.assertEqual(ftp_ep.attributes.get("path_params"), ["file"])
        self.assertEqual([(e.source_id, e.target_id) for e in edges], [("ep:get:/ftp/:file", "sink:ftp")])

    def test_app_use_bare_middleware_without_handler_is_skipped(self) -> None:
        server_ts = """
        app.use('/rest/basket', security.isAuthorized())
        app.get('/health', healthCheck())
        """
        health_ts = "export function healthCheck () { return (req, res) => { res.send('ok') } }\n"
        routes = extract_express_routes(server_ts, "repo/server.ts")
        handlers = extract_handler_functions(health_ts, "repo/routes/health.ts")
        nodes, _edges = collect_express_endpoints(
            routes,
            handlers,
            [],
            service="svc",
            project_id="p1",
        )
        self.assertEqual([n.node_id for n in nodes], ["ep:get:/health"])

    def test_one_hop_same_file_helper_links_sink_and_params(self) -> None:
        server_ts = "app.get('/snippets/fixes/:key', serveCodeFixes())\n"
        fixes_ts = """
        export const readFixes = (key: string) => {
          return fs.readFileSync(key)
        }
        export const serveCodeFixes = () => (req, res) => {
          const { filter } = req.query
          const data = readFixes(req.params.key)
          res.json({ filter, data })
        }
        """
        routes = extract_express_routes(server_ts, "repo/server.ts")
        handlers = extract_handler_functions(fixes_ts, "repo/routes/fixes.ts")
        helper_sink = _make_sink("sink:read", "repo/routes/fixes.ts", 3)
        nodes, edges = collect_express_endpoints(
            routes,
            handlers,
            [(helper_sink, "repo/routes/fixes.ts", 3)],
            service="svc",
            project_id="p1",
            source_texts={"repo/routes/fixes.ts": fixes_ts},
        )
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].attributes.get("query_params"), ["filter"])
        self.assertEqual(nodes[0].attributes.get("path_params"), ["key"])
        self.assertEqual([(e.source_id, e.target_id) for e in edges], [("ep:get:/snippets/fixes/:key", "sink:read")])

    def test_extract_handler_params_handles_destructured_request_and_headers(self) -> None:
        src = """
        export function performRedirect () {
          return ({ query, headers }: Request, res: Response) => {
            const toUrl = query.to
            const token = headers['x-csrf']
            const alt = req.header('X-Custom')
            return toUrl + token + alt
          }
        }
        """
        params = extract_handler_params(src, 1, len(src.splitlines()), route_path="/redirect")
        self.assertEqual(params["query_params"], ("to",))
        self.assertEqual(set(params["header_params"]), {"x-csrf", "X-Custom"})


class TypeScriptRouteExtractionEdgeCaseTests(unittest.TestCase):
    """Route extraction must not be confused by braces inside string literals."""

    def test_express_route_extraction_handles_braces_inside_string_literals(self) -> None:
        ts_src = (
            "function handler(req, res) {\n"
            "  const txt = '} }';\n"
            "  return db.query(req.query.q);\n"
            "}\n"
            "app.get('/ts', authMiddleware, asyncHandler(handler));\n"
        )
        routes = extract_express_routes(ts_src, "repo/routes.ts")
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].handler, "handler")


if __name__ == "__main__":
    unittest.main()
