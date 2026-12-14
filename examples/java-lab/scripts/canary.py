"""Wallfacer Java lab internal canary (loopback only).

Serves a static SVG that a probe can request through an SSRF sink. The
listener binds 127.0.0.1 only, so the canary is reachable exclusively from
the target process on the same host.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer


class CanaryHandler(BaseHTTPRequestHandler):
    """Return a recognisable SVG body for any GET request."""

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        body = b'<svg xmlns="http://www.w3.org/2000/svg"><text>WALLFACER-INTERNAL-CANARY-OK</text></svg>'
        self.send_response(200)
        self.send_header("Content-Type", "image/svg+xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 19999), CanaryHandler).serve_forever()
