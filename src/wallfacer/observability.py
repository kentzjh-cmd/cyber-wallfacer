"""Pure-stdlib structured logging and context propagation for Cyber Wallfacer."""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import os
import sys
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any, TextIO

from wallfacer.guardrails import Redactor, RegexRedactor

_ROOT_LOGGER_NAME = "wallfacer"
_HANDLER_TAG = "_wallfacer_managed"

_RUN_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar("wallfacer_run_id", default=None)
_PROJECT_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "wallfacer_project_id", default=None
)
_CHAIN_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "wallfacer_chain_id", default=None
)


def current_log_context() -> dict[str, str]:
    """Return active non-empty correlation context fields."""
    ctx: dict[str, str] = {}
    run_id = _RUN_ID.get()
    project_id = _PROJECT_ID.get()
    chain_id = _CHAIN_ID.get()
    if run_id:
        ctx["run_id"] = run_id
    if project_id:
        ctx["project_id"] = project_id
    if chain_id:
        ctx["chain_id"] = chain_id
    return ctx


@contextlib.contextmanager
def log_context(
    *,
    run_id: str | None = None,
    project_id: str | None = None,
    chain_id: str | None = None,
) -> Iterator[None]:
    """Bind correlation identifiers for the active context and restore on exit."""
    tokens: list[tuple[contextvars.ContextVar[str | None], contextvars.Token[str | None]]] = []
    if run_id is not None:
        tokens.append((_RUN_ID, _RUN_ID.set(run_id)))
    if project_id is not None:
        tokens.append((_PROJECT_ID, _PROJECT_ID.set(project_id)))
    if chain_id is not None:
        tokens.append((_CHAIN_ID, _CHAIN_ID.set(chain_id)))
    try:
        yield
    finally:
        for var, token in reversed(tokens):
            var.reset(token)


class JsonLineFormatter(logging.Formatter):
    """Format log records as single-line structured JSON objects with secret redaction."""

    def __init__(self, redactor: Redactor | None = None) -> None:
        super().__init__()
        self._redactor: Redactor = redactor or RegexRedactor()

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": self._redactor.redact_text(record.getMessage()),
        }
        payload.update(current_log_context())
        event = record.__dict__.get("event")
        if isinstance(event, str) and event:
            payload["event"] = event
        fields = record.__dict__.get("fields")
        if isinstance(fields, dict) and fields:
            payload["fields"] = self._redactor.redact_mapping(dict(fields))
        if isinstance(record.exc_info, tuple):
            payload["exc_info"] = self._redactor.redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False, default=str)


class RedactingTextFormatter(logging.Formatter):
    """Format plain-text log records with secret redaction."""

    def __init__(self, fmt: str | None = None, redactor: Redactor | None = None) -> None:
        super().__init__(fmt)
        self._redactor: Redactor = redactor or RegexRedactor()

    def format(self, record: logging.LogRecord) -> str:
        return self._redactor.redact_text(super().format(record))


def get_logger(name: str) -> logging.Logger:
    """Return a logger scoped under the ``wallfacer`` namespace."""
    if name == _ROOT_LOGGER_NAME or name.startswith(f"{_ROOT_LOGGER_NAME}."):
        return logging.getLogger(name)
    return logging.getLogger(f"{_ROOT_LOGGER_NAME}.{name}")


def _resolve_level(level: int | str | None) -> int:
    if isinstance(level, int):
        return level
    if isinstance(level, str):
        candidate = level.strip().upper()
        if candidate.isdigit():
            return int(candidate)
        mapped = logging.getLevelName(candidate)
        if isinstance(mapped, int):
            return mapped
    return logging.INFO


def configure_logging(
    *,
    level: int | str | None = None,
    stream: TextIO | None = None,
    json_format: bool = True,
) -> logging.Logger:
    """Configure the ``wallfacer`` root logger idempotently."""
    root = logging.getLogger(_ROOT_LOGGER_NAME)
    for existing in list(root.handlers):
        if getattr(existing, _HANDLER_TAG, False) or isinstance(existing, logging.NullHandler):
            root.removeHandler(existing)

    handler: logging.Handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    setattr(handler, _HANDLER_TAG, True)
    if json_format:
        handler.setFormatter(JsonLineFormatter())
    else:
        handler.setFormatter(RedactingTextFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))

    resolved = _resolve_level(level)
    handler.setLevel(resolved)
    root.setLevel(resolved)
    root.addHandler(handler)
    root.propagate = False
    return root


def configure_logging_from_env() -> logging.Logger | None:
    """Configure logging only when ``WALLFACER_LOG_LEVEL`` is explicitly set."""
    raw_level = os.environ.get("WALLFACER_LOG_LEVEL", "").strip()
    if not raw_level:
        return None
    raw_fmt = os.environ.get("WALLFACER_LOG_FORMAT", "json").strip().lower()
    return configure_logging(level=raw_level, json_format=(raw_fmt != "text"))


def _ensure_null_handler() -> None:
    root = logging.getLogger(_ROOT_LOGGER_NAME)
    if not root.handlers:
        root.addHandler(logging.NullHandler())


_ensure_null_handler()


__all__ = [
    "JsonLineFormatter",
    "RedactingTextFormatter",
    "configure_logging",
    "configure_logging_from_env",
    "current_log_context",
    "get_logger",
    "log_context",
]
