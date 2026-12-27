"""Layer-typed evidence anchoring (N3-1).

PRD §6.6 generalizes "verified anchor" to be *layer-typed*: a code quote is one
subtype, not the definition of verification. This module adds the four anchor
kinds and the mechanical verifiers that back them:

* ``code_quote`` — file + line range + content fingerprint (code layer).
* ``config_quote`` — file + line range + hash (IaC/K8s/WAF/EDR/baseline).
* ``cloud_receipt`` — read-only cloud/K8s API receipt (call + digest).
* ``runtime_window`` — runtime observation window (start/end timestamps).

The verifiers are pure stdlib and never call the network: a cloud receipt is a
declared read-only call record whose digest is checked, and a runtime window is
checked for ordering only. Each verifier returns a ``LayeredAnchor`` whose
``fingerprint`` is derived deterministically from the anchor coordinates, so an
anchor can be re-verified later and compared against a stored fingerprint.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentGuardrailError, ToolInputError
from wallfacer.agentcore.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    _read_confined_text,
    _resolve_confined_path,
    is_workspace_control_file,
    parse_evidence_ref,
)
from wallfacer.paths import content_fingerprint

__all__ = [
    "LAYERED_ANCHOR_SCHEMA_VERSION",
    "AnchorKind",
    "AnchorLayer",
    "LayeredAnchor",
    "layered_anchor_summary",
    "verify_layered_anchor",
    "verify_layered_anchors",
]

LAYERED_ANCHOR_SCHEMA_VERSION = "wallfacer.layered_anchor.v1"

_READ_ONLY_CALL_RE = re.compile(
    r"^(?:Get|List|Describe|Show|Read|Query|Search|Head|get|list|describe|show|read|query|search|head)(?:$|[_\-:/]|[A-Z])"
)
_DIGEST_RE = re.compile(r"^(?:sha(?:1|256|384|512)|md5):[0-9a-fA-F]{8,}$|^[0-9a-zA-Z+/=_-]{8,}$")
_MUTATING_VERBS = (
    "create",
    "update",
    "delete",
    "patch",
    "put",
    "post",
    "apply",
    "set",
    "remove",
    "attach",
    "detach",
    "replace",
    "scale",
)
_MIN_QUOTE_CHARS = 4
_CODE_SUFFIXES = (
    ".py",
    ".pyi",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".go",
    ".java",
    ".kt",
    ".rb",
    ".php",
    ".cs",
    ".rs",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".sh",
)
_CONFIG_SUFFIXES = (
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".conf",
    ".cfg",
    ".xml",
    ".tf",
    ".tfvars",
    ".hcl",
    ".env",
    ".properties",
)
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
_CONFIG_BASENAMES = frozenset(
    {
        "caddyfile",
        "httpd.conf",
        "apache2.conf",
        "nginx.conf",
        "traefik.yml",
        "traefik.yaml",
        "haproxy.cfg",
        "envoy.yaml",
        "envoy.yml",
    }
)


class AnchorLayer(str, Enum):
    """Layer that produced the anchor."""

    CODE = "code"
    CONFIG = "config"
    CLOUD_K8S = "cloud_k8s"
    RUNTIME = "runtime"


class AnchorKind(str, Enum):
    """Mechanically checkable anchor shape."""

    CODE_QUOTE = "code_quote"
    CONFIG_QUOTE = "config_quote"
    CLOUD_RECEIPT = "cloud_receipt"
    RUNTIME_WINDOW = "runtime_window"


_LAYER_TO_KIND = {
    AnchorLayer.CODE: AnchorKind.CODE_QUOTE,
    AnchorLayer.CONFIG: AnchorKind.CONFIG_QUOTE,
    AnchorLayer.CLOUD_K8S: AnchorKind.CLOUD_RECEIPT,
    AnchorLayer.RUNTIME: AnchorKind.RUNTIME_WINDOW,
}


@dataclass(frozen=True, slots=True)
class LayeredAnchor:
    """A verified, layer-typed anchor (PRD §6.6)."""

    layer: AnchorLayer
    kind: AnchorKind
    ref: str
    fingerprint: str
    location: str = ""
    line_start: int = 0
    line_end: int = 0
    window_start: str = ""
    window_end: str = ""
    digest: str = ""
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "layer": self.layer.value,
            "kind": self.kind.value,
            "ref": self.ref,
            "fingerprint": self.fingerprint,
            "location": self.location,
            "schema_version": LAYERED_ANCHOR_SCHEMA_VERSION,
        }
        if self.line_start:
            payload["line_start"] = self.line_start
            payload["line_end"] = self.line_end or self.line_start
        if self.window_start:
            payload["window_start"] = self.window_start
            payload["window_end"] = self.window_end
        if self.digest:
            payload["digest"] = self.digest
        if self.detail:
            payload["detail"] = dict(self.detail)
        return payload


def _normalize_layer(raw: Any) -> AnchorLayer:
    text = str(raw or "").strip().lower()
    if text in ("code", "code_quote", "source"):
        return AnchorLayer.CODE
    if text in ("config", "config_quote", "policy", "iac", "waf", "edr", "baseline"):
        return AnchorLayer.CONFIG
    if text in ("cloud_k8s", "cloud", "k8s", "cloud_receipt", "identity", "iam"):
        return AnchorLayer.CLOUD_K8S
    if text in ("runtime", "runtime_window", "observation"):
        return AnchorLayer.RUNTIME
    raise ToolInputError(
        f"Unsupported anchor layer {raw!r}; expected code/config/cloud_k8s/runtime."
    )


def _anchor_fingerprint(parts: Mapping[str, Any]) -> str:
    canonical = ";".join(
        f"{key}={parts[key]}" for key in sorted(parts) if parts[key] not in (None, "")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _quote_normalize(text: str) -> str:
    return " ".join(str(text or "").split())


def _verify_file_quote(
    *,
    layer: AnchorLayer,
    ref: str,
    roots: Sequence[Path],
    quote: str | None,
    max_file_bytes: int,
    tool_name: str,
) -> LayeredAnchor:
    ref_path, start, end = parse_evidence_ref(ref)
    try:
        candidate, matched_root = _resolve_confined_path(roots, ref_path)
    except AgentGuardrailError as exc:
        raise ToolInputError(f"anchor rejected: {exc}") from exc
    if not candidate.is_file():
        raise ToolInputError(f"anchor points at a missing file: {ref_path!r}.")
    if is_workspace_control_file(candidate, matched_root):
        raise ToolInputError(
            f"anchor rejected: {ref_path!r} is a workspace control/artifact file and cannot anchor findings."
        )
    low_name = candidate.name.lower()
    if low_name.endswith((".sarif", ".sarif.json", ".probes.json")):
        raise ToolInputError(
            f"anchor rejected: {ref_path!r} is a generated scan artifact and cannot anchor findings."
        )
    suffix = candidate.suffix.lower()
    if layer is AnchorLayer.CODE and suffix not in _CODE_SUFFIXES:
        raise ToolInputError(
            f"anchor {ref_path!r} is not a source code file for a code_quote anchor."
        )
    if (
        layer is AnchorLayer.CONFIG
        and suffix not in _CONFIG_SUFFIXES
        and candidate.name.lower() not in _CONFIG_BASENAMES
        and not candidate.name.lower().startswith("caddyfile.")
    ):
        raise ToolInputError(
            f"anchor {ref_path!r} is not a config/policy file for a config_quote anchor."
        )
    content = _read_confined_text(candidate, ref_path, max_file_bytes)
    lines = content.splitlines()
    if start < 1 or end < start or end > len(lines):
        raise ToolInputError(
            f"anchor {ref_path}:{start}-{end} is out of range (1..{len(lines)})."
        )
    excerpt = "\n".join(lines[start - 1 : end])
    norm_quote = _quote_normalize(quote or "")
    if len(norm_quote) < _MIN_QUOTE_CHARS:
        raise ToolInputError(
            "anchor verification requires a quote with at least "
            f"{_MIN_QUOTE_CHARS} non-whitespace characters."
        )
    if norm_quote not in _quote_normalize(excerpt):
        raise ToolInputError(
            f"anchor quote mismatch for {ref}: the quote does not appear in lines {start}-{end}."
        )
    rel = str(candidate.relative_to(matched_root)).replace("\\", "/")
    fingerprint = content_fingerprint(rel, content)
    return LayeredAnchor(
        layer=layer,
        kind=_LAYER_TO_KIND[layer],
        ref=f"{rel}:{start}-{end}",
        fingerprint=fingerprint,
        location=rel,
        line_start=start,
        line_end=end,
        digest=fingerprint,
        detail={"quote_chars": len(norm_quote)},
    )


def _verify_cloud_receipt(
    *,
    ref: str,
    call: Any,
    digest: Any,
    tool_name: str,
) -> LayeredAnchor:
    call_text = str(call or ref or "").strip()
    if not call_text:
        raise ToolInputError("cloud_receipt anchor requires a read-only API call description.")
    if any(ch in call_text for ch in (";", "|", "&", "`", "$", "\n", "\r")):
        raise ToolInputError(
            f"cloud_receipt anchor rejected: {call_text!r} contains disallowed shell/command metacharacters."
        )
    raw_verb = call_text.split()[0].strip(":/")
    verb = raw_verb.lower()
    if any(m in call_text.lower() for m in _MUTATING_VERBS):
        if not all(m not in re.split(r"[^a-z]+", call_text.lower()) for m in _MUTATING_VERBS) or any(
            verb.startswith(m) for m in _MUTATING_VERBS
        ):
            raise ToolInputError(
                f"cloud_receipt anchor rejected: {call_text!r} contains a mutating verb, "
                "but only read-only Describe*/Get*/List* receipts may anchor evidence."
            )
    if re.search(r"(?:Or|_|-)(?:Create|Update|Delete|Patch|Put|Post|Apply|Set|Remove|Attach|Detach|Replace|Scale)", raw_verb, re.IGNORECASE):
        raise ToolInputError(
            f"cloud_receipt anchor rejected: {call_text!r} is a compound mutating verb."
        )
    if not _READ_ONLY_CALL_RE.match(raw_verb) and not _READ_ONLY_CALL_RE.match(verb):
        raise ToolInputError(
            f"cloud_receipt anchor rejected: {call_text!r} is not a recognized read-only call."
        )
    digest_text = str(digest or "").strip()
    if not digest_text:
        raise ToolInputError("cloud_receipt anchor requires a receipt digest (hash of the API response).")
    if not _DIGEST_RE.match(digest_text):
        raise ToolInputError(
            f"cloud_receipt anchor rejected: digest {digest_text!r} is malformed; "
            "expected sha256:<hex> or an 8+ character receipt digest."
        )
    fingerprint = _anchor_fingerprint(
        {"kind": AnchorKind.CLOUD_RECEIPT.value, "call": call_text, "digest": digest_text}
    )
    return LayeredAnchor(
        layer=AnchorLayer.CLOUD_K8S,
        kind=AnchorKind.CLOUD_RECEIPT,
        ref=ref or call_text,
        fingerprint=fingerprint,
        location=call_text,
        digest=digest_text,
        detail={"call": call_text},
    )


def _parse_iso(raw: Any) -> datetime:
    text = str(raw or "").strip()
    if not text or not _ISO_RE.match(text):
        raise ToolInputError(
            f"runtime_window anchor expects ISO-8601 timestamps, got {raw!r}."
        )
    normalized = text.replace(" ", "T")
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ToolInputError(f"runtime_window anchor has an invalid timestamp {raw!r}: {exc}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _verify_runtime_window(
    *,
    ref: str,
    window_start: Any,
    window_end: Any,
    tool_name: str,
) -> LayeredAnchor:
    start = _parse_iso(window_start)
    end = _parse_iso(window_end)
    if end < start:
        raise ToolInputError(
            "runtime_window anchor rejected: window_end precedes window_start."
        )
    start_iso = start.isoformat()
    end_iso = end.isoformat()
    fingerprint = _anchor_fingerprint(
        {"kind": AnchorKind.RUNTIME_WINDOW.value, "start": start_iso, "end": end_iso, "ref": ref}
    )
    return LayeredAnchor(
        layer=AnchorLayer.RUNTIME,
        kind=AnchorKind.RUNTIME_WINDOW,
        ref=ref or f"runtime-window:{start_iso}/{end_iso}",
        fingerprint=fingerprint,
        window_start=start_iso,
        window_end=end_iso,
        detail={"window_seconds": round((end - start).total_seconds(), 3)},
    )


def verify_layered_anchor(
    payload: Mapping[str, Any],
    *,
    roots: Sequence[Path] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    tool_name: str = "verify_layered_anchor",
) -> LayeredAnchor:
    """Verify one layer-typed anchor payload and return a ``LayeredAnchor``.

    The payload must declare ``layer`` (equivalently ``kind``); the verifier
    dispatches to the layer-specific mechanical check. Code and config anchors
    must resolve inside ``roots`` and match a verbatim quote in the declared
    line range; cloud receipts must be read-only calls with a digest; runtime
    windows must be ordered ISO-8601 timestamps.
    """
    if not isinstance(payload, Mapping):
        raise ToolInputError(f"{tool_name} expects a mapping anchor payload.")
    raw_layer = payload.get("layer")
    if raw_layer in (None, "") and payload.get("kind") not in (None, ""):
        raw_layer = payload.get("kind")
    layer = _normalize_layer(raw_layer)
    kind = _LAYER_TO_KIND[layer]
    ref = str(payload.get("ref") or payload.get("evidence_ref") or "").strip()

    if layer in (AnchorLayer.CODE, AnchorLayer.CONFIG):
        if not roots:
            raise ToolInputError(
                f"{tool_name} requires at least one confined root to verify a {kind.value} anchor."
            )
        return _verify_file_quote(
            layer=layer,
            ref=ref,
            roots=roots,
            quote=payload.get("quote") or payload.get("code_quote"),
            max_file_bytes=max_file_bytes,
            tool_name=tool_name,
        )
    if layer is AnchorLayer.CLOUD_K8S:
        return _verify_cloud_receipt(
            ref=ref,
            call=payload.get("call") or payload.get("receipt_call") or payload.get("api_call") or ref,
            digest=payload.get("digest") or payload.get("receipt_digest"),
            tool_name=tool_name,
        )
    return _verify_runtime_window(
        ref=ref,
        window_start=payload.get("window_start") or payload.get("start"),
        window_end=payload.get("window_end") or payload.get("end"),
        tool_name=tool_name,
    )


def verify_layered_anchors(
    payloads: Sequence[Mapping[str, Any]],
    *,
    roots: Sequence[Path] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    tool_name: str = "verify_layered_anchors",
) -> list[LayeredAnchor]:
    """Verify a sequence of layer-typed anchors."""
    if not isinstance(payloads, (list, tuple)):
        raise ToolInputError(f"{tool_name} expects a list of anchor payloads.")
    anchors: list[LayeredAnchor] = []
    seen: set[str] = set()
    for payload in payloads:
        anchor = verify_layered_anchor(
            payload,
            roots=roots,
            max_file_bytes=max_file_bytes,
            tool_name=tool_name,
        )
        key = f"{anchor.layer.value}|{anchor.kind.value}|{anchor.ref}|{anchor.fingerprint}"
        if key in seen:
            continue
        seen.add(key)
        anchors.append(anchor)
    return anchors


def layered_anchor_summary(anchors: Sequence[LayeredAnchor]) -> dict[str, Any]:
    """Summarize layered anchors by layer and kind (schema ``wallfacer.layered_anchor.v1``)."""
    by_layer: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    layers_present: list[str] = []
    for anchor in anchors:
        layer_value = anchor.layer.value
        by_layer[layer_value] = by_layer.get(layer_value, 0) + 1
        kind_value = anchor.kind.value
        by_kind[kind_value] = by_kind.get(kind_value, 0) + 1
        if layer_value not in layers_present:
            layers_present.append(layer_value)
    return {
        "schema_version": LAYERED_ANCHOR_SCHEMA_VERSION,
        "total": len(anchors),
        "by_layer": by_layer,
        "by_kind": by_kind,
        "layers_present": layers_present,
        "anchors": [anchor.to_dict() for anchor in anchors],
    }
