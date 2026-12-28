"""Localhost (127.0.0.1) Project Workspace workbench built on Python stdlib http.server."""

from __future__ import annotations

import json
import select
import socket
import threading
import time
import urllib.parse
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from wallfacer.agentcore import RegexRedactor
from wallfacer.graph import GraphStore
from wallfacer.models import CollaborationBudget
from wallfacer.observability import configure_logging_from_env, get_logger
from wallfacer.web import WebServerConfig
from wallfacer.web.dashboard import DASHBOARD_HTML
from wallfacer.web.insights import parse_query_bool, parse_query_top_n
from wallfacer.web.state import WorkbenchState, _validate_project_id

_logger = get_logger(__name__)
_REDACTOR = RegexRedactor()
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# Hard cap on the number of concurrently open Server-Sent Events streams.
# Every open stream pins one OS thread of the ThreadingHTTPServer, so an
# unbounded number of streams can exhaust the process thread limit.
MAX_SSE_STREAMS = 8


class _SseStreamLimiter:
    """Thread-safe counter bounding the number of concurrently open SSE streams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = 0

    def acquire(self, limit: int) -> bool:
        """Reserve a stream slot; return False when the cap is already reached."""
        with self._lock:
            if self._active >= limit:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        """Release a stream slot; the active counter never drops below zero."""
        with self._lock:
            if self._active > 0:
                self._active -= 1

    @property
    def active(self) -> int:
        """Number of SSE streams currently open."""
        with self._lock:
            return self._active


SSE_STREAM_LIMITER = _SseStreamLimiter()


def _sse_client_disconnected(conn: socket.socket) -> bool:
    """Return True when the SSE peer closed the connection (EOF pending)."""
    try:
        readable, _, _ = select.select([conn], [], [], 0)
        if not readable:
            return False
        try:
            chunk = conn.recv(1, socket.MSG_PEEK | getattr(socket, "MSG_DONTWAIT", 0))
        except BlockingIOError:
            return False
        return chunk == b""
    except (OSError, ValueError):
        return True


class _PayloadTooLargeError(ValueError):
    """Raised when an HTTP request Content-Length exceeds the configured limit."""


class _UnsupportedMediaTypeError(ValueError):
    """Raised when a mutating HTTP request lacks ``application/json`` Content-Type."""


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    """IPv6-enabled ThreadingHTTPServer for ``::1`` loopback binding."""

    address_family = socket.AF_INET6


def _parse_int_field(body: dict[str, Any], key: str, default: int) -> int:
    if key not in body:
        return default
    raw = body[key]
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"{key!r} must be an integer")
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key!r} must be an integer") from exc


def _parse_host_header(raw_host: str) -> tuple[str | None, int | None]:
    """Parse an HTTP Host header into ``(lowercase_hostname, port)`` or ``(None, None)``."""
    stripped = raw_host.strip()
    if not stripped:
        return None, None
    try:
        parsed = urllib.parse.urlsplit(f"//{stripped}")
        port = parsed.port
    except ValueError:
        return None, None
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        return None, None
    return parsed.hostname.lower(), port


def _is_allowed_origin(raw_url: str, allowed_hosts: frozenset[str], server_port: int) -> bool:
    """Return True if ``raw_url`` (Origin or Referer) matches an allowed host and server port."""
    stripped = raw_url.strip()
    if not stripped or stripped.lower() == "null":
        return False
    try:
        parsed = urllib.parse.urlsplit(stripped)
        port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.hostname.lower() not in allowed_hosts:
        return False
    effective_port = port if port is not None else (80 if scheme == "http" else 443)
    return effective_port == server_port


def create_workbench_server(
    workspace_dirs: Sequence[str] = (),
    config: WebServerConfig | None = None,
    allow_non_loopback: bool = False,
    store: GraphStore | None = None,
) -> ThreadingHTTPServer:
    """Create a localhost-bound ``ThreadingHTTPServer`` serving the workspace workbench."""
    configure_logging_from_env()
    cfg = config if config is not None else WebServerConfig()
    if not allow_non_loopback and cfg.host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind Web workbench to non-loopback host {cfg.host!r}; "
            "use 127.0.0.1 or pass allow_non_loopback=True explicitly."
        )

    state = WorkbenchState(
        workspace_dirs=workspace_dirs,
        store=store,
        allowed_workspace_roots=cfg.allowed_workspace_roots,
        max_concurrent_jobs=cfg.max_concurrent_jobs,
        max_stored_runs=cfg.max_stored_runs,
    )
    allowed_hosts = (
        _LOOPBACK_HOSTS
        if not allow_non_loopback
        else (_LOOPBACK_HOSTS | {cfg.host.strip("[]").lower()})
    )
    max_body_bytes = max(1024, int(cfg.max_body_bytes))
    # The SSE cap may be overridden by the server config when it exposes the
    # optional attribute; otherwise the module-level default applies.
    max_sse_streams = MAX_SSE_STREAMS
    raw_sse_limit = getattr(cfg, "max_sse_streams", None)
    if (
        isinstance(raw_sse_limit, int)
        and not isinstance(raw_sse_limit, bool)
        and raw_sse_limit > 0
    ):
        max_sse_streams = raw_sse_limit

    class _Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            try:
                self.request.settimeout(30.0)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:
            return None

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            redacted = _REDACTOR.redact_mapping(payload)
            body = json.dumps(redacted, indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, code: int, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _validate_request_headers(self, *, is_mutating: bool) -> bool:
            addr = self.server.server_address
            server_port = int(addr[1]) if isinstance(addr, tuple) and len(addr) >= 2 else cfg.port
            host_headers = self.headers.get_all("Host") or []
            if len(host_headers) != 1:
                _logger.warning(
                    "Rejected request with missing or duplicate Host header",
                    extra={"event": "web.reject_host", "fields": {"path": self.path}},
                )
                self._send_json(403, {"error": "Forbidden: invalid Host header."})
                return False
            raw_host = host_headers[0] or ""
            hostname, host_port = _parse_host_header(raw_host)
            host_valid = hostname is not None and hostname in allowed_hosts
            if host_valid and host_port is not None and host_port != server_port:
                host_valid = False
            if not host_valid:
                _logger.warning(
                    "Rejected request with disallowed Host header",
                    extra={"event": "web.reject_host", "fields": {"path": self.path}},
                )
                self._send_json(403, {"error": "Forbidden: invalid Host header."})
                return False

            origin = self.headers.get("Origin")
            if origin is not None:
                if origin.strip().lower() == "null" or not _is_allowed_origin(
                    origin, allowed_hosts, server_port
                ):
                    _logger.warning(
                        "Rejected cross-origin request",
                        extra={"event": "web.reject_origin", "fields": {"path": self.path}},
                    )
                    self._send_json(403, {"error": "Forbidden: cross-origin request rejected."})
                    return False

            if is_mutating and origin is None:
                sec_fetch_site = self.headers.get("Sec-Fetch-Site")
                if sec_fetch_site is not None and sec_fetch_site.strip().lower() not in (
                    "same-origin",
                    "none",
                ):
                    _logger.warning(
                        "Rejected cross-site mutating request",
                        extra={"event": "web.reject_sec_fetch_site", "fields": {"path": self.path}},
                    )
                    self._send_json(403, {"error": "Forbidden: cross-site request rejected."})
                    return False
                referer = self.headers.get("Referer")
                if referer is not None and not _is_allowed_origin(
                    referer, allowed_hosts, server_port
                ):
                    _logger.warning(
                        "Rejected cross-origin Referer on mutating request",
                        extra={"event": "web.reject_referer", "fields": {"path": self.path}},
                    )
                    self._send_json(403, {"error": "Forbidden: cross-origin Referer rejected."})
                    return False

            return True

        def _read_json_body(self) -> dict[str, Any]:
            raw_ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if raw_ctype != "application/json":
                raise _UnsupportedMediaTypeError(
                    "Unsupported Media Type: expected Content-Type: application/json."
                )
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len) if raw_len is not None else 0
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length < 0:
                raise ValueError("Negative Content-Length header is invalid.")
            if length > max_body_bytes:
                raise _PayloadTooLargeError(
                    f"Request body too large ({length} bytes > max {max_body_bytes} bytes)."
                )
            if length == 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            if not raw.strip():
                return {}
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("Request JSON body must be an object.")
            return parsed

        def do_GET(self) -> None:
            if not self._validate_request_headers(is_mutating=False):
                return
            parsed_url = urllib.parse.urlparse(self.path)
            path = parsed_url.path
            if path == "/":
                self._send_html(200, DASHBOARD_HTML)
                return
            if path == "/api/connectors/catalog":
                query = urllib.parse.parse_qs(parsed_url.query)
                layer_vals = query.get("layer")
                try:
                    self._send_json(
                        200,
                        state.get_connector_catalog(layer=layer_vals[0] if layer_vals else None),
                    )
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if path == "/api/workspaces":
                self._send_json(
                    200,
                    {
                        "workspaces": state.list_workspaces(),
                        "store_backend": state.store_backend,
                        "read_only": cfg.read_only,
                    },
                )
                return
            parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "status":
                try:
                    self._send_json(200, state.get_status(parts[2]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "sarif":
                try:
                    self._send_json(200, state.get_sarif(parts[2]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "runs":
                try:
                    self._send_json(200, {"runs": state.list_runs(parts[2])})
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "events":
                self._stream_workspace_events(parts[2], parsed_url.query)
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "coverage":
                query = urllib.parse.parse_qs(parsed_url.query)
                run_vals = query.get("run_id")
                try:
                    self._send_json(
                        200,
                        state.get_coverage(parts[2], run_id=run_vals[0] if run_vals else None),
                    )
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "lineage":
                query = urllib.parse.parse_qs(parsed_url.query)
                run_vals = query.get("run_id")
                try:
                    self._send_json(
                        200,
                        state.get_exploration_lineage(
                            parts[2], run_id=run_vals[0] if run_vals else None
                        ),
                    )
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 4
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "context-matrix"
            ):
                try:
                    self._send_json(200, state.get_context_matrix(parts[2]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 4
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "choke-points"
            ):
                query = urllib.parse.parse_qs(parsed_url.query)
                run_vals = query.get("run_id")
                try:
                    top_n = parse_query_top_n(query, default=5)
                    include_mitigated = parse_query_bool(query, "include_mitigated", default=False)
                    self._send_json(
                        200,
                        state.get_choke_points(
                            parts[2],
                            run_id=run_vals[0] if run_vals else None,
                            top_n=top_n,
                            include_mitigated=include_mitigated,
                        ),
                    )
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 5
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "runs"
            ):
                try:
                    self._send_json(200, state.get_run(parts[2], parts[4]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 6
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "runs"
                and parts[5] == "sarif"
            ):
                try:
                    self._send_json(200, state.get_run_sarif(parts[2], parts[4]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 6
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "runs"
                and parts[5] == "lineage"
            ):
                try:
                    self._send_json(
                        200,
                        state.get_exploration_lineage(parts[2], run_id=parts[4]),
                    )
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            self._send_json(404, {"error": f"Unknown route: {path}"})

        def _stream_workspace_events(self, project_id: str, raw_query: str) -> None:
            # Bound the number of concurrently open streams: each one pins a thread.
            if not SSE_STREAM_LIMITER.acquire(max_sse_streams):
                _logger.warning(
                    "Rejected SSE stream: concurrency cap reached",
                    extra={
                        "event": "web.sse_cap_reached",
                        "fields": {"path": self.path, "limit": max_sse_streams},
                    },
                )
                self._send_json(
                    503,
                    {
                        "error": (
                            "Too many concurrent event streams are open "
                            f"(limit {max_sse_streams}). "
                            "Close an existing workspace event stream and retry."
                        )
                    },
                )
                return
            try:
                self._stream_workspace_events_stream(project_id, raw_query)
            finally:
                SSE_STREAM_LIMITER.release()

        def _stream_workspace_events_stream(self, project_id: str, raw_query: str) -> None:
            try:
                sig = state.get_runs_signature(project_id)
                initial_runs = state.list_runs(project_id)
            except KeyError as exc:
                self._send_json(404, {"error": str(exc)})
                return

            query = urllib.parse.parse_qs(raw_query)
            once = query.get("once", [""])[0].lower() in ("1", "true", "yes")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close" if once else "keep-alive")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if once:
                self.close_connection = True

            def _emit_snapshot(runs_payload: list[dict[str, Any]]) -> None:
                safe_payload = _REDACTOR.redact_mapping({"runs": runs_payload})
                body = json.dumps(safe_payload, ensure_ascii=False)
                chunk = f"event: snapshot\ndata: {body}\n\n".encode()
                self.wfile.write(chunk)
                self.wfile.flush()

            try:
                _emit_snapshot(initial_runs)
                if once:
                    return
                last_sig = sig
                last_ping = time.monotonic()
                while True:
                    time.sleep(0.8)
                    if _sse_client_disconnected(self.connection):
                        return
                    new_sig = state.get_runs_signature(project_id)
                    if new_sig != last_sig:
                        last_sig = new_sig
                        _emit_snapshot(state.list_runs(project_id))
                        last_ping = time.monotonic()
                    elif time.monotonic() - last_ping >= 15.0:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        last_ping = time.monotonic()
            except (BrokenPipeError, ConnectionResetError, OSError, KeyError):
                return

        def do_POST(self) -> None:
            if not self._validate_request_headers(is_mutating=True):
                return
            if cfg.read_only:
                self._send_json(
                    405,
                    {"error": "Web dashboard is running in read-only mode. Run commands via CLI."},
                )
                return
            parsed_url = urllib.parse.urlparse(self.path)
            path = parsed_url.path
            try:
                body = self._read_json_body()
                if path == "/api/workspaces":
                    ws = state.create_or_load_workspace(body)
                    self._send_json(
                        201,
                        {"project_id": ws.project_id, "name": ws.name, "root_dir": ws.root_dir},
                    )
                    return

                parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
                if len(parts) >= 4 and parts[0] == "api" and parts[1] == "workspaces":
                    project_id = _validate_project_id(parts[2])
                    action = "/".join(parts[3:])
                    if action == "sources":
                        self._send_json(200, state.add_source(project_id, body))
                        return
                    if action == "bindings":
                        self._send_json(200, state.add_binding(project_id, body))
                        return
                    if action == "sources/check":
                        self._send_json(200, state.check_sources(project_id))
                        return
                    if action == "sync":
                        self._send_json(200, state.sync(project_id))
                        return
                    if action == "align":
                        raw_targets = body.get("target_files")
                        if raw_targets is not None and not isinstance(raw_targets, list):
                            raise ValueError("'target_files' must be an array of file paths.")
                        targets = [str(item) for item in raw_targets] if raw_targets else None
                        self._send_json(200, state.align_config(project_id, target_files=targets))
                        return
                    if action == "audit":
                        raw_targets = body.get("target_files")
                        if raw_targets is not None and not isinstance(raw_targets, list):
                            raise ValueError("'target_files' must be an array of file paths.")
                        targets = [str(item) for item in raw_targets] if raw_targets else None
                        self._send_json(200, state.audit_code(project_id, target_files=targets))
                        return
                    if action == "deduce":
                        self._send_json(200, state.deduce(project_id, body.get("target_node_id")))
                        return
                    if action == "collaborate":
                        budget_obj: CollaborationBudget | None = None
                        if any(
                            k in body
                            for k in (
                                "max_rounds_per_gate",
                                "max_total_tasks",
                                "max_concurrent_verifications",
                            )
                        ):
                            budget_obj = CollaborationBudget(
                                max_rounds_per_gate=_parse_int_field(body, "max_rounds_per_gate", 3),
                                max_total_tasks=_parse_int_field(body, "max_total_tasks", 24),
                                max_concurrent_verifications=_parse_int_field(
                                    body, "max_concurrent_verifications", 4
                                ),
                            )
                        query = urllib.parse.parse_qs(parsed_url.query)
                        async_query = query.get("async", [""])[0].lower() in ("1", "true", "yes")
                        run_async = bool(body.get("async", False)) or async_query
                        auto_close = bool(body.get("auto_close", False))
                        if run_async:
                            job = state.start_collaborate_job(
                                project_id,
                                target_node_id=body.get("target_node_id"),
                                budget=budget_obj,
                                auto_close=auto_close,
                            )
                            encoded_pid = urllib.parse.quote(project_id, safe="")
                            encoded_rid = urllib.parse.quote(str(job["run_id"]), safe="")
                            job["poll_url"] = f"/api/workspaces/{encoded_pid}/runs/{encoded_rid}"
                            self._send_json(202, job)
                            return
                        self._send_json(
                            200,
                            state.collaborate(
                                project_id,
                                target_node_id=body.get("target_node_id"),
                                budget=budget_obj,
                                auto_close=auto_close,
                            ),
                        )
                        return
                    if action == "verify":
                        self._send_json(200, state.verify(project_id, body.get("chain_id")))
                        return
                    if action == "close":
                        self._send_json(200, state.close(project_id, body.get("chain_id")))
                        return
                    if action == "edges/override":
                        self._send_json(200, state.override_edge(project_id, body))
                        return

                self._send_json(404, {"error": f"Unknown route: {path}"})
            except _PayloadTooLargeError as exc:
                self._send_json(413, {"error": str(exc)})
            except _UnsupportedMediaTypeError as exc:
                self._send_json(415, {"error": str(exc)})
            except KeyError as exc:
                _logger.warning(
                    "Workbench resource not found",
                    extra={"event": "web.api_not_found", "fields": {"path": path, "error": _REDACTOR.redact_text(str(exc))}},
                )
                self._send_json(404, {"error": str(exc)})
            except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
                _logger.warning(
                    "Workbench API request error",
                    extra={"event": "web.api_error", "fields": {"path": path, "error": _REDACTOR.redact_text(str(exc))}},
                )
                self._send_json(400, {"error": str(exc)})

    bind_host = cfg.host.strip("[]")
    base_cls: type[ThreadingHTTPServer] = (
        _IPv6ThreadingHTTPServer if ":" in bind_host else ThreadingHTTPServer
    )

    class _ManagedWorkbenchServer(base_cls):  # type: ignore[valid-type,misc]
        def server_close(self) -> None:
            try:
                state.shutdown()
            finally:
                super().server_close()

    server = _ManagedWorkbenchServer((bind_host, cfg.port), _Handler)
    _logger.info(
        "Workbench server bound",
        extra={
            "event": "web.server_bound",
            "fields": {
                "host": cfg.host,
                "port": server.server_address[1],
                "workspaces": len(workspace_dirs),
                "store_backend": state.store_backend,
            },
        },
    )
    return server


__all__ = ["WorkbenchState", "create_workbench_server"]
