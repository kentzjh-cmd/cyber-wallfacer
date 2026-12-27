"""In-process loopback HTTP twin server for L1 deterministic verification (S1-2)."""

from __future__ import annotations

import collections
import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from wallfacer.sandbox.twin.contract import (
    TwinAuthRequirement,
    TwinContract,
    TwinRewrite,
    TwinRoute,
    TwinSinkSpec,
)
from wallfacer.sandbox.twin.waf_shim import WafRuleShim


def _apply_rewrites(path: str, rewrites: tuple[TwinRewrite, ...]) -> str:
    current = path
    for rw in rewrites:
        if rw.kind == "prefix":
            if current.startswith(rw.pattern):
                current = rw.replacement + current[len(rw.pattern) :]
        elif rw.kind == "regex":
            current = re.sub(rw.pattern, rw.replacement, current)
    if not current.startswith("/"):
        current = "/" + current
    return current


def _check_auth(auth: TwinAuthRequirement, headers: dict[str, str]) -> bool:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    val = lower_headers.get(auth.header.lower(), "")
    if not val:
        return False
    if auth.expected_prefix and not val.startswith(auth.expected_prefix):
        return False
    if auth.expected_value:
        candidate = val[len(auth.expected_prefix) :] if auth.expected_prefix else val
        return candidate == auth.expected_value
    return True


def _extract_param_value(
    route: TwinRoute,
    path: str,
    query: str,
    headers: dict[str, str],
    body: str,
) -> str:
    if route.param_carrier == "query":
        parsed = urllib.parse.parse_qs(query, keep_blank_values=True)
        vals = parsed.get(route.param_name)
        if vals:
            return vals[0]
        # Fallback: inspect full decoded query string when param name differs.
        return urllib.parse.unquote_plus(query)
    if route.param_carrier == "json":
        try:
            obj = json.loads(body)
            if isinstance(obj, dict) and route.param_name in obj:
                return str(obj[route.param_name])
        except json.JSONDecodeError:
            pass
        return body
    if route.param_carrier == "body":
        parsed = urllib.parse.parse_qs(body, keep_blank_values=True)
        vals = parsed.get(route.param_name)
        if vals:
            return vals[0]
        return body
    if route.param_carrier == "header":
        lower_headers = {k.lower(): v for k, v in headers.items()}
        return lower_headers.get(route.param_name.lower(), "")
    if route.param_carrier == "cookie":
        lower_headers = {k.lower(): v for k, v in headers.items()}
        return lower_headers.get("cookie", "")
    return path


def _render_sink_response(
    sink: TwinSinkSpec,
    param_value: str,
) -> tuple[int, str, dict[str, str]]:
    if sink.type == "json_min_items":
        items = [{"id": idx + 1, "name": f"twin-canary-item-{idx + 1}"} for idx in range(max(sink.json_item_count, 1))]
        payload: dict[str, Any] = {sink.json_path: items}
        headers = {"Content-Type": "application/json", **sink.canary_headers}
        return sink.canary_status, json.dumps(payload), headers
    if sink.type == "canary_echo":
        body = sink.canary_body or f"WALLFACER_TWIN_CANARY:{param_value}"
        headers = {"Content-Type": "text/plain", **sink.canary_headers}
        return sink.canary_status, body, headers
    headers = dict(sink.canary_headers)
    if "Content-Type" not in headers:
        headers["Content-Type"] = "text/plain"
    return sink.canary_status, sink.canary_body, headers


class TwinHttpServer:
    """Single-process loopback-only HTTP server implementing a ``TwinContract``."""

    def __init__(
        self,
        contract: TwinContract,
        waf_shim: WafRuleShim,
        *,
        host: str = "127.0.0.1",
    ) -> None:
        if host != "127.0.0.1":
            raise ValueError(f"TwinHttpServer only allows loopback host '127.0.0.1', got {host!r}")
        self._contract = contract
        self._waf_shim = waf_shim
        self._host = host
        self._lock = threading.RLock()
        self._patched_routes: set[str] = set()
        self._request_log: collections.deque[dict[str, Any]] = collections.deque(maxlen=1000)
        self._stopped = False

        outer = self

        class _Handler(BaseHTTPRequestHandler):
            timeout = 10.0
            def do_GET(self) -> None:
                self._dispatch("GET")

            def do_POST(self) -> None:
                self._dispatch("POST")

            def do_PUT(self) -> None:
                self._dispatch("PUT")

            def do_PATCH(self) -> None:
                self._dispatch("PATCH")

            def do_DELETE(self) -> None:
                self._dispatch("DELETE")

            def do_HEAD(self) -> None:
                self._dispatch("HEAD")

            def do_OPTIONS(self) -> None:
                self._dispatch("OPTIONS")

            def _dispatch(self, method: str) -> None:
                try:
                    content_len = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    content_len = 0
                raw_body = self.rfile.read(min(max(content_len, 0), 1_048_576)) if content_len > 0 else b""
                body_str = raw_body.decode("utf-8", errors="replace")
                headers_dict = {k: v for k, v in self.headers.items()}
                split = urllib.parse.urlsplit(self.path)
                status, resp_body, resp_headers = outer._handle_request(
                    method=method,
                    raw_path=split.path,
                    query=split.query,
                    headers=headers_dict,
                    body=body_str,
                )
                encoded = resp_body.encode("utf-8")
                self.send_response(status)
                for k, v in resp_headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(encoded)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer((self._host, 0), _Handler)
        self._server.daemon_threads = True
        self._port = int(self._server.server_address[1])
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._port

    @property
    def waf_base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}/waf"

    @property
    def direct_base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}/direct"

    @property
    def request_log(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._request_log)

    def mark_route_patched(self, path: str) -> None:
        """Simulate a code-level fix on ``path`` during closure verification."""
        with self._lock:
            self._patched_routes.add(path.rstrip("/") or "/")

    def clear_patched_routes(self) -> None:
        with self._lock:
            self._patched_routes.clear()

    def start(self) -> TwinHttpServer:
        if self._thread is None:
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            thread = self._thread
            self._thread = None
        if thread is not None:
            self._server.shutdown()
            thread.join(timeout=2.0)
        self._server.server_close()

    def __enter__(self) -> TwinHttpServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _match_route(self, path: str, method: str) -> tuple[TwinRoute | None, bool]:
        norm = path.rstrip("/") or "/"
        method_upper = method.upper()
        path_matched = False
        for route in self._contract.routes:
            route_norm = route.path.rstrip("/") or "/"
            if norm == route_norm:
                path_matched = True
                if method_upper in route.methods:
                    return route, True
        return None, path_matched

    def _handle_request(
        self,
        *,
        method: str,
        raw_path: str,
        query: str,
        headers: dict[str, str],
        body: str,
    ) -> tuple[int, str, dict[str, str]]:
        if raw_path == "/waf" or raw_path.startswith("/waf/"):
            via = "waf"
            inner_path = raw_path[len("/waf") :] or "/"
        elif raw_path == "/direct" or raw_path.startswith("/direct/"):
            via = "direct"
            inner_path = raw_path[len("/direct") :] or "/"
        else:
            return 404, '{"error": "twin route prefix must be /waf or /direct"}', {"Content-Type": "application/json"}

        with self._lock:
            self._request_log.append(
                {"via": via, "method": method, "path": inner_path, "query": query}
            )
            patched_routes = set(self._patched_routes)

        extra_headers: dict[str, str] = {}
        if via == "waf":
            decision = self._waf_shim.evaluate(
                method=method,
                path=inner_path,
                query=query,
                headers=headers,
                body=body,
            )
            if decision.matched_rule_ids:
                extra_headers["X-Wallfacer-Matched-Rules"] = ",".join(decision.matched_rule_ids)
            if decision.event_id:
                extra_headers["X-Wallfacer-Event-Id"] = decision.event_id
            if decision.blocked:
                return decision.status_code, decision.body, {**decision.headers, **extra_headers}
            inner_path = _apply_rewrites(inner_path, self._contract.rewrites)

        route, path_matched = self._match_route(inner_path, method)
        if route is None:
            if path_matched:
                return 405, '{"error": "method not allowed"}', {"Content-Type": "application/json", **extra_headers}
            return 404, '{"error": "not found"}', {"Content-Type": "application/json", **extra_headers}

        if route.auth is not None and not _check_auth(route.auth, headers):
            return (
                route.auth.reject_status,
                '{"error": "authentication required"}',
                {
                    "Content-Type": "application/json",
                    "X-Wallfacer-Auth-Required": route.auth.scheme,
                    **extra_headers,
                },
            )

        route_norm = route.path.rstrip("/") or "/"
        if route.sink is not None and route_norm not in patched_routes:
            param_val = _extract_param_value(route, inner_path, query, headers, body)
            triggered = False
            if route.sink.trigger_pattern:
                try:
                    triggered = bool(re.search(route.sink.trigger_pattern, param_val, flags=re.IGNORECASE))
                except re.error:
                    triggered = route.sink.trigger_pattern.lower() in param_val.lower()
            elif param_val:
                triggered = True
            if triggered:
                st, b, h = _render_sink_response(route.sink, param_val)
                return st, b, {**h, **extra_headers}

        return route.default_status, route.default_body, {**route.default_headers, **extra_headers}
