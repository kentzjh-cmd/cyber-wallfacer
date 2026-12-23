"""Regression tests for the M12 hardening fixes: SSE stream cap and Ant matching.

Two confirmed defects are covered:

1. ``wallfacer.web.server`` served an unbounded number of concurrent Server-Sent
   Events streams, each pinning one thread of the ``ThreadingHTTPServer``.
2. ``wallfacer.collectors.code_java._ant_pattern_matches`` did not implement
   Spring ``AntPathMatcher`` semantics for ``**`` (zero-segment prefix) and ``?``.
"""

from __future__ import annotations

import json
import shutil
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from wallfacer.collectors.code_java import (
    SecurityMatcherRule,
    _ant_pattern_matches,
    extract_security_matcher_rules,
    extract_spring_routes,
)
from wallfacer.web import WebServerConfig
from wallfacer.web.server import (
    MAX_SSE_STREAMS,
    SSE_STREAM_LIMITER,
    create_workbench_server,
)
from wallfacer.workspace import LocalWorkspaceManager


@dataclass(frozen=True, slots=True)
class _SmallSseCapConfig(WebServerConfig):
    """Web workbench config lowering the SSE concurrency cap for tests."""

    max_sse_streams: int = 2


def _open_sse_stream(host: str, port: int, project_id: str) -> tuple[socket.socket, bytes]:
    """Open a raw HTTP connection that keeps one SSE stream alive."""
    conn = socket.create_connection((host, port), timeout=5)
    request = (
        f"GET /api/workspaces/{project_id}/events HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Accept: text/event-stream\r\n"
        "Connection: keep-alive\r\n"
"\r\n"
    )
    conn.sendall(request.encode("utf-8"))
    conn.settimeout(5)
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = conn.recv(4096)
        if not chunk:
            break
        head += chunk
    return conn, head


_ADMIN_CONTROLLER_SRC = """\
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    @GetMapping
    public String overview() {
        return "ok";
    }
}
"""

_NESTED_ADMIN_CONTROLLER_SRC = """\
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    @GetMapping("/users/{id}")
    public String user(@PathVariable String id) {
        return id;
    }
}
"""

_ADMIN_SECURITY_SRC = """\
@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/admin/**").authenticated()
        );
        return http.build();
    }
}
"""


def _admin_security_rules() -> list[SecurityMatcherRule]:
    """Extract the ``/api/admin/**`` ``SecurityFilterChain`` matcher rule."""
    rules = extract_security_matcher_rules(_ADMIN_SECURITY_SRC, "SecurityConfig.java")
    self_check = [(rule.pattern, rule.action) for rule in rules]
    assert self_check == [("/api/admin/**", "authenticated")], self_check
    return rules


class AntPatternMatchingTests(unittest.TestCase):
    """Spring Ant-style route pattern matching semantics."""

    def test_double_star_matches_nested_paths_and_zero_segment_prefix(self) -> None:
        # A trailing ``/**`` spans zero or more whole path segments.
        self.assertTrue(_ant_pattern_matches("/api/**", "/api/users/1"))
        self.assertTrue(_ant_pattern_matches("/api/**", "/api"))
        self.assertTrue(_ant_pattern_matches("/api/**", "/api/"))
        self.assertTrue(_ant_pattern_matches("/api/**", "/api/users"))
        self.assertTrue(_ant_pattern_matches("/**", "/"))
        self.assertTrue(_ant_pattern_matches("/**", "/a/b/c"))

    def test_single_star_never_crosses_a_segment_boundary(self) -> None:
        self.assertFalse(_ant_pattern_matches("/api/*", "/api/users/1"))
        self.assertTrue(_ant_pattern_matches("/api/*", "/api/users"))
        self.assertFalse(_ant_pattern_matches("/api/*", "/api"))

    def test_exact_pattern_matches_exactly(self) -> None:
        self.assertTrue(_ant_pattern_matches("/api/users", "/api/users"))
        self.assertFalse(_ant_pattern_matches("/api/users", "/api/users/1"))
        self.assertFalse(_ant_pattern_matches("/api/users", "/api/user"))

    def test_question_mark_matches_exactly_one_character(self) -> None:
        self.assertTrue(_ant_pattern_matches("/api/?", "/api/x"))
        self.assertFalse(_ant_pattern_matches("/api/?", "/api/xy"))
        self.assertFalse(_ant_pattern_matches("/api/?", "/api/"))

    def test_literal_regex_metacharacters_are_not_treated_as_wildcards(self) -> None:
        self.assertTrue(_ant_pattern_matches("/api/v1.0/x", "/api/v1.0/x"))
        self.assertFalse(_ant_pattern_matches("/api/v1.0/x", "/api/v1X0/x"))
        self.assertTrue(_ant_pattern_matches("/api/a+b", "/api/a+b"))
        self.assertFalse(_ant_pattern_matches("/api/a+b", "/api/aab"))

    def test_middle_double_star_matches_zero_or_more_segments(self) -> None:
        self.assertTrue(_ant_pattern_matches("/a/**/b", "/a/b"))
        self.assertTrue(_ant_pattern_matches("/a/**/b", "/a/x/b"))
        self.assertTrue(_ant_pattern_matches("/a/**/b", "/a/x/y/b"))
        self.assertFalse(_ant_pattern_matches("/a/**/b", "/a/x/y"))

    def test_security_filter_chain_rule_guards_zero_segment_route_path(self) -> None:
        """A ``/api/admin/**`` matcher must also guard the bare ``/api/admin`` route."""
        routes = extract_spring_routes(
            _ADMIN_CONTROLLER_SRC,
            "AdminController.java",
            security_rules=_admin_security_rules(),
        )
        by_path = {route.path: route for route in routes}
        self.assertIn("/api/admin", by_path)
        self.assertTrue(by_path["/api/admin"].auth_required)
        self.assertIn(
            "SecurityFilterChain:authenticated(/api/admin/**)",
            by_path["/api/admin"].auth_middlewares,
        )

    def test_security_filter_chain_rule_guards_nested_route_path(self) -> None:
        """A ``/api/admin/**`` matcher must guard a nested controller route."""
        routes = extract_spring_routes(
            _NESTED_ADMIN_CONTROLLER_SRC,
            "AdminController.java",
            security_rules=_admin_security_rules(),
        )
        by_path = {route.path: route for route in routes}
        self.assertIn("/api/admin/users/{id}", by_path)
        self.assertTrue(by_path["/api/admin/users/{id}"].auth_required)
        self.assertIn(
            "SecurityFilterChain:authenticated(/api/admin/**)",
            by_path["/api/admin/users/{id}"].auth_middlewares,
        )


class SseStreamCapTests(unittest.TestCase):
    """The workbench must bound concurrently open SSE streams."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws_dir = Path(self._tmp.name) / "orders-benchmark"
        shutil.copytree(
            Path("examples/orders-benchmark"),
            self.ws_dir,
            ignore=shutil.ignore_patterns("runs"),
        )
        self.project_id = LocalWorkspaceManager().load_workspace(str(self.ws_dir)).project_id
        # Wait briefly for any SSE handler thread from a preceding test to release its slot.
        deadline = time.monotonic() + 5.0
        while SSE_STREAM_LIMITER.active > 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        self._baseline = SSE_STREAM_LIMITER.active

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _serve(self) -> tuple[object, int, threading.Thread]:
        server = create_workbench_server(
            [str(self.ws_dir)],
            config=_SmallSseCapConfig(host="127.0.0.1", port=0, open_browser=False),
        )
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, port, thread

    def test_extra_stream_beyond_cap_gets_503_and_counter_recovers(self) -> None:
        server, port, thread = self._serve()
        streams: list[socket.socket] = []
        try:
            # Fill the cap (2 streams) and confirm both are really streaming.
            for _ in range(2):
                conn, head = _open_sse_stream("127.0.0.1", port, self.project_id)
                streams.append(conn)
                self.assertIn(b" 200 ", head.split(b"\r\n", 1)[0])
                self.assertIn(b"text/event-stream", head)
            self.assertEqual(SSE_STREAM_LIMITER.active, self._baseline + 2)

            # The next stream must be rejected with 503 and a JSON error body.
            url = f"http://127.0.0.1:{port}/api/workspaces/{self.project_id}/events"
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(url, timeout=5)
            self.assertEqual(ctx.exception.code, 503)
            payload = json.loads(ctx.exception.read().decode("utf-8"))
            self.assertIn("error", payload)
            self.assertIn("event streams", str(payload["error"]))
            # The rejected request must not have consumed a stream slot.
            self.assertEqual(SSE_STREAM_LIMITER.active, self._baseline + 2)

            # Closing the clients releases every slot (no counter leak).
            for conn in streams:
                conn.close()
            deadline = time.monotonic() + 15.0
            while (
                SSE_STREAM_LIMITER.active != self._baseline
                and time.monotonic() < deadline
            ):
                time.sleep(0.1)
            self.assertEqual(SSE_STREAM_LIMITER.active, self._baseline)

            # A new stream is accepted again once the slots are free.
            conn, head = _open_sse_stream("127.0.0.1", port, self.project_id)
            streams.append(conn)
            self.assertIn(b" 200 ", head.split(b"\r\n", 1)[0])
        finally:
            for conn in streams:
                try:
                    conn.close()
                except OSError:
                    pass
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_once_stream_is_unchanged_and_releases_its_slot(self) -> None:
        server, port, thread = self._serve()
        try:
            url = f"http://127.0.0.1:{port}/api/workspaces/{self.project_id}/events?once=1"
            with urllib.request.urlopen(url, timeout=5) as resp:
                status = resp.status
                ctype = resp.headers.get("Content-Type", "")
                body = resp.read().decode("utf-8")
            self.assertEqual(status, 200)
            self.assertIn("text/event-stream", ctype)
            self.assertIn("event: snapshot", body)
            self.assertEqual(SSE_STREAM_LIMITER.active, self._baseline)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_module_default_cap_is_bounded(self) -> None:
        self.assertGreater(MAX_SSE_STREAMS, 0)
        self.assertLessEqual(MAX_SSE_STREAMS, 64)


if __name__ == "__main__":
    unittest.main()
