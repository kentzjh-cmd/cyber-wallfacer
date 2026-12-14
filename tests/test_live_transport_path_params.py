"""Regression tests for the path-template handling of the live transport.

The Java, Python and TypeScript extractors all emit REST route templates such
as "/system/notice/{noticeId}". A probe parameter that names such a placeholder
must be substituted into the path: the target answers the literal template with
HTTP 400, which the engine would report as a false negative on a route that is
in fact reachable.
"""

from __future__ import annotations

import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from wallfacer.sandbox.live_transport import perform_request


class LiveTransportPathTemplateTests(unittest.TestCase):
    """The live transport has to fill the route templates of the extractors."""

    def _serve(self) -> tuple[str, list[str]]:
        recorded: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server API
                recorded.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return f"http://127.0.0.1:{server.server_address[1]}", recorded

    def test_path_parameter_is_substituted_into_the_route(self) -> None:
        base_url, recorded = self._serve()
        response = perform_request(
            "GET",
            base_url,
            "/system/notice/{noticeId}",
            {"noticeId": "1", "q": "x"},
            {},
            None,
            allow_remote=False,
            verify_tls=True,
        )
        self.assertEqual(response.status, 200)
        self.assertEqual(recorded, ["/system/notice/1?q=x"])

    def test_path_parameter_value_is_url_quoted(self) -> None:
        base_url, recorded = self._serve()
        perform_request(
            "GET",
            base_url,
            "/tool/gen/download/{tableName}",
            {"tableName": "../etc/passwd"},
            {},
            None,
            allow_remote=False,
            verify_tls=True,
        )
        self.assertEqual(recorded, ["/tool/gen/download/..%2Fetc%2Fpasswd"])


if __name__ == "__main__":
    unittest.main()
