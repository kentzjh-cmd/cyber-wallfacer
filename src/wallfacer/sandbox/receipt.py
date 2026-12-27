"""Content-addressed verifiable HTTP probe receipts and verbatim quote checks (M12-5)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wallfacer.agentcore import Redactor, RegexRedactor

_RECEIPT_PREFIX = "receipt:"
_MAX_SNIPPET_CHARS = 4096
_CONTENT_ADDRESSED_ID_RE = re.compile(r"^rcpt-[0-9a-f]{16}$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _redact_headers(
    headers: Mapping[str, str],
    redactor: Redactor,
) -> tuple[tuple[str, str], ...]:
    redacted_map = redactor.redact_mapping({str(k): str(v) for k, v in headers.items()})
    return tuple(sorted((str(k), str(v)) for k, v in redacted_map.items()))


@dataclass(frozen=True, slots=True)
class HttpReceipt:
    """Immutable, redacted, content-addressed record of a single sandbox HTTP exchange."""

    receipt_id: str
    method: str
    url: str
    request_headers: tuple[tuple[str, str], ...]
    request_body: str
    status_code: int
    response_headers: tuple[tuple[str, str], ...]
    response_body_snippet: str
    channel: str = "waf"
    chain_id: str = ""
    gate_id: str = ""
    recorded_at: str = ""

    @property
    def raw_ref(self) -> str:
        """Canonical ``Evidence.raw_ref`` pointer for this receipt."""
        return f"{_RECEIPT_PREFIX}{self.receipt_id}"

    def searchable_response_text(self) -> str:
        """Return canonical text corpus used for deterministic verbatim quote verification."""
        header_lines = "\n".join(f"{k}: {v}" for k, v in self.response_headers)
        return f"HTTP {self.status_code}\n{header_lines}\n\n{self.response_body_snippet}"

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a JSON-compatible dictionary."""
        return {
            "receipt_id": self.receipt_id,
            "method": self.method,
            "url": self.url,
            "request_headers": [[k, v] for k, v in self.request_headers],
            "request_body": self.request_body,
            "status_code": self.status_code,
            "response_headers": [[k, v] for k, v in self.response_headers],
            "response_body_snippet": self.response_body_snippet,
            "channel": self.channel,
            "chain_id": self.chain_id,
            "gate_id": self.gate_id,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HttpReceipt:
        """Deserialize an :class:`HttpReceipt` from a JSON dictionary."""
        req_headers = tuple(
            (str(pair[0]), str(pair[1]))
            for pair in data.get("request_headers", ())
            if isinstance(pair, (list, tuple)) and len(pair) == 2
        )
        resp_headers = tuple(
            (str(pair[0]), str(pair[1]))
            for pair in data.get("response_headers", ())
            if isinstance(pair, (list, tuple)) and len(pair) == 2
        )
        return cls(
            receipt_id=str(data["receipt_id"]),
            method=str(data.get("method", "GET")),
            url=str(data.get("url", "")),
            request_headers=req_headers,
            request_body=str(data.get("request_body", "")),
            status_code=int(data.get("status_code", 0)),
            response_headers=resp_headers,
            response_body_snippet=str(data.get("response_body_snippet", "")),
            channel=str(data.get("channel", "waf")),
            chain_id=str(data.get("chain_id", "")),
            gate_id=str(data.get("gate_id", "")),
            recorded_at=str(data.get("recorded_at", "")),
        )


def _redact_url_credentials(url: str, redactor: Redactor) -> str:
    """Strip URL userinfo and redact query/path tokens before persisting."""
    text = str(url)
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return redactor.redact_text(text)
    netloc = parsed.netloc
    if "@" in netloc:
        _, hostport = netloc.rsplit("@", 1)
        netloc = f"[REDACTED_SECRET]@{hostport}"
    query = parsed.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            masked = redactor.redact_mapping({k: v})
            redacted_pairs.append((k, str(masked.get(k, v))))
        query = urllib.parse.urlencode(redacted_pairs, doseq=True)
    rebuilt = urllib.parse.urlunsplit(
        (parsed.scheme, netloc, parsed.path, query, parsed.fragment)
    )
    return redactor.redact_text(rebuilt)


def _compute_receipt_id(
    *,
    method: str,
    url: str,
    request_headers: tuple[tuple[str, str], ...],
    request_body: str,
    status_code: int,
    response_headers: tuple[tuple[str, str], ...],
    response_body_snippet: str,
    channel: str,
) -> str:
    canonical_payload = json.dumps(
        {
            "method": method.upper(),
            "url": url,
            "request_headers": request_headers,
            "request_body": request_body,
            "status_code": int(status_code),
            "response_headers": response_headers,
            "response_body_snippet": response_body_snippet,
            "channel": channel,
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical_payload).hexdigest()[:16]
    return f"rcpt-{digest}"


def build_http_receipt(
    *,
    method: str,
    url: str,
    status_code: int,
    request_headers: Mapping[str, str] | None = None,
    request_body: str | None = None,
    response_headers: Mapping[str, str] | None = None,
    response_body_snippet: str = "",
    channel: str = "waf",
    chain_id: str = "",
    gate_id: str = "",
    redactor: Redactor | None = None,
) -> HttpReceipt:
    """Create a redacted, content-addressed :class:`HttpReceipt`."""
    active_redactor = redactor or RegexRedactor()
    safe_url = _redact_url_credentials(str(url), active_redactor)
    safe_req_headers = _redact_headers(request_headers or {}, active_redactor)
    safe_req_body = active_redactor.redact_text(str(request_body or ""))[:_MAX_SNIPPET_CHARS]
    safe_resp_headers = _redact_headers(response_headers or {}, active_redactor)
    safe_resp_body = active_redactor.redact_text(str(response_body_snippet or ""))[
        :_MAX_SNIPPET_CHARS
    ]

    receipt_id = _compute_receipt_id(
        method=method.upper(),
        url=safe_url,
        request_headers=safe_req_headers,
        request_body=safe_req_body,
        status_code=int(status_code),
        response_headers=safe_resp_headers,
        response_body_snippet=safe_resp_body,
        channel=channel,
    )
    return HttpReceipt(
        receipt_id=receipt_id,
        method=method.upper(),
        url=safe_url,
        request_headers=safe_req_headers,
        request_body=safe_req_body,
        status_code=int(status_code),
        response_headers=safe_resp_headers,
        response_body_snippet=safe_resp_body,
        channel=channel,
        chain_id=chain_id,
        gate_id=gate_id,
        recorded_at=_utc_now_iso(),
    )


def verify_verbatim_quote(quote: str, receipt: HttpReceipt) -> bool:
    """Return True iff non-empty ``quote`` appears verbatim in ``receipt``'s response corpus."""
    if not quote:
        return False
    return quote in receipt.searchable_response_text()


class HttpReceiptStore:
    """Thread-safe in-memory and optional on-disk content-addressed receipt store."""

    def __init__(self, receipts_dir: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._dir: Path | None = Path(receipts_dir).resolve() if receipts_dir is not None else None
        self._by_id: dict[str, HttpReceipt] = {}
        self._order: list[str] = []

    @property
    def receipts_dir(self) -> Path | None:
        """Directory where JSON receipts are persisted, or None if memory-only."""
        return self._dir

    def save(self, receipt: HttpReceipt) -> str:
        """Persist ``receipt`` (atomically when on disk) and return its ``raw_ref``."""
        rid = str(receipt.receipt_id or "")
        if not rid or "/" in rid or "\\" in rid or ".." in rid:
            raise ValueError(f"Invalid receipt_id {rid!r}: path separators and '..' are forbidden.")
        with self._lock:
            self._by_id[rid] = receipt
            if rid not in self._order:
                self._order.append(rid)
            if self._dir is not None:
                self._dir.mkdir(parents=True, exist_ok=True)
                target = (self._dir / f"{rid}.json").resolve()
                if target.parent != self._dir:
                    raise ValueError(f"Receipt path escapes receipts_dir for {rid!r}.")
                fd, tmp_name = tempfile.mkstemp(
                    dir=self._dir,
                    prefix=f".{rid}.",
                    suffix=".tmp",
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(
                            json.dumps(receipt.to_dict(), indent=2, ensure_ascii=False) + "\n"
                        )
                    os.replace(tmp_name, target)
                except BaseException:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
            return receipt.raw_ref

    def load(self, raw_ref: str) -> HttpReceipt | None:
        """Resolve an :class:`HttpReceipt` by ``receipt:<id>`` or raw ``receipt_id``."""
        rid = raw_ref[len(_RECEIPT_PREFIX) :] if raw_ref.startswith(_RECEIPT_PREFIX) else raw_ref
        if not rid or "/" in rid or "\\" in rid or ".." in rid:
            return None
        with self._lock:
            cached = self._by_id.get(rid)
            if cached is not None:
                return cached
            if self._dir is None:
                return None
            path = (self._dir / f"{rid}.json").resolve()
            if path.parent != self._dir or not path.is_file():
                return None
            try:
                loaded = HttpReceipt.from_dict(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError, KeyError):
                return None
            if loaded.receipt_id != rid:
                return None
            if _CONTENT_ADDRESSED_ID_RE.match(rid):
                expected = _compute_receipt_id(
                    method=loaded.method,
                    url=loaded.url,
                    request_headers=loaded.request_headers,
                    request_body=loaded.request_body,
                    status_code=loaded.status_code,
                    response_headers=loaded.response_headers,
                    response_body_snippet=loaded.response_body_snippet,
                    channel=loaded.channel,
                )
                if expected != rid:
                    return None
            self._by_id[rid] = loaded
            return loaded

    def resolve_corpus(self, raw_ref: str) -> str | None:
        """Return searchable response text for ``raw_ref`` (compatible with ``enforce_verdict_evidence``)."""
        receipt = self.load(raw_ref)
        return receipt.searchable_response_text() if receipt is not None else None

    def latest_for_chain(
        self,
        chain_id: str,
        *,
        channel: str | None = None,
    ) -> HttpReceipt | None:
        """Return the most recently saved receipt for ``chain_id`` (optionally filtered by channel)."""
        with self._lock:
            for rid in reversed(self._order):
                rec = self._by_id[rid]
                if rec.chain_id != chain_id:
                    continue
                if channel is not None and rec.channel != channel:
                    continue
                return rec
            return None

    def list_receipts(self) -> list[HttpReceipt]:
        """Return all receipts cached in insertion order."""
        with self._lock:
            return [self._by_id[rid] for rid in self._order]


__all__ = [
    "HttpReceipt",
    "HttpReceiptStore",
    "build_http_receipt",
    "verify_verbatim_quote",
]
