"""Declarative target contract schema for the L1 in-process TwinSandbox (S1-1)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.models import KillChainStage
from wallfacer.sandbox.live import LiveProbeProfile

VALID_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
VALID_PARAM_CARRIERS: frozenset[str] = frozenset(
    {"query", "body", "json", "header", "path", "cookie"}
)
VALID_AUTH_SCHEMES: frozenset[str] = frozenset(
    {"bearer", "header", "api_key", "cookie", "basic"}
)
VALID_SINK_TYPES: frozenset[str] = frozenset(
    {"body_regex", "json_min_items", "status_in", "header_regex", "canary_echo"}
)
VALID_REWRITE_KINDS: frozenset[str] = frozenset({"prefix", "regex"})
VALID_WAF_MODES: frozenset[str] = frozenset({"block", "detect_only", "off"})


class TwinContractError(ValueError):
    """Raised when a declarative L1 twin contract fails schema validation."""

    def __init__(self, field_path: str, detail: str) -> None:
        self.field_path = field_path
        self.detail = detail
        super().__init__(f"{field_path}: {detail}")


@dataclass(frozen=True)
class TwinAuthRequirement:
    """Authentication precondition enforced by a twin target route."""

    scheme: str = "bearer"
    header: str = "Authorization"
    expected_prefix: str = "Bearer "
    expected_value: str = ""
    reject_status: int = 401


@dataclass(frozen=True)
class TwinSinkSpec:
    """Harmless canary response specification when a probe triggers a route sink."""

    type: str
    trigger_pattern: str = ""
    canary_body: str = ""
    canary_status: int = 200
    canary_headers: dict[str, str] = field(default_factory=dict)
    json_path: str = "data"
    json_item_count: int = 0


@dataclass(frozen=True)
class TwinRoute:
    """One deterministic HTTP route hosted by the L1 twin target server."""

    path: str
    methods: tuple[str, ...] = ("GET",)
    param_carrier: str = "query"
    param_name: str = "q"
    auth: TwinAuthRequirement | None = None
    sink: TwinSinkSpec | None = None
    default_status: int = 200
    default_body: str = '{"data": []}'
    default_headers: dict[str, str] = field(
        default_factory=lambda: {"Content-Type": "application/json"}
    )


@dataclass(frozen=True)
class TwinRewrite:
    """Path rewrite rule simulating Nginx / Ingress routing before reaching the target."""

    pattern: str
    replacement: str
    kind: str = "prefix"


@dataclass(frozen=True)
class TwinContract:
    """Validated declarative contract describing an L1 twin target + WAF shim."""

    contract_id: str
    routes: tuple[TwinRoute, ...]
    rewrites: tuple[TwinRewrite, ...] = ()
    waf_mode: str = "block"
    waf_rules: tuple[str, ...] = ()
    supported_stages: tuple[KillChainStage, ...] = (
        KillChainStage.WAF_BYPASS,
        KillChainStage.INITIAL_ACCESS,
    )
    waf_host_header: str = ""
    description: str = ""


def _require_str(mapping: dict[str, Any], key: str, path: str, *, allow_empty: bool = False) -> str:
    val = mapping.get(key)
    if not isinstance(val, str):
        raise TwinContractError(path, f"must be a string, got {type(val).__name__}")
    cleaned = val.strip()
    if not allow_empty and not cleaned:
        raise TwinContractError(path, "must be a non-empty string")
    return cleaned


def _parse_headers_dict(raw: Any, path: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise TwinContractError(path, f"must be an object mapping header names to strings, got {type(raw).__name__}")
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip():
            raise TwinContractError(f"{path}.{k!r}", "header name must be a non-empty string")
        if not isinstance(v, str):
            raise TwinContractError(f"{path}.{k}", f"header value must be a string, got {type(v).__name__}")
        out[k.strip()] = v
    return out


def _parse_auth(raw: Any, path: str) -> TwinAuthRequirement | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise TwinContractError(path, f"must be an object, got {type(raw).__name__}")
    scheme = str(raw.get("scheme") or "bearer").strip().lower()
    if scheme not in VALID_AUTH_SCHEMES:
        raise TwinContractError(
            f"{path}.scheme",
            f"unsupported auth scheme {scheme!r}; expected one of {sorted(VALID_AUTH_SCHEMES)}",
        )
    default_header = "Cookie" if scheme == "cookie" else ("X-API-Key" if scheme == "api_key" else "Authorization")
    header = str(raw.get("header") or default_header).strip()
    if not header:
        raise TwinContractError(f"{path}.header", "must be a non-empty string")
    default_prefix = "Bearer " if scheme == "bearer" else ("Basic " if scheme == "basic" else "")
    expected_prefix = str(raw.get("expected_prefix", default_prefix))
    expected_value = str(raw.get("expected_value", ""))
    reject_status = raw.get("reject_status", 401)
    if not isinstance(reject_status, int) or isinstance(reject_status, bool) or not (400 <= reject_status <= 499):
        raise TwinContractError(f"{path}.reject_status", "must be an HTTP 4xx integer status code")
    return TwinAuthRequirement(
        scheme=scheme,
        header=header,
        expected_prefix=expected_prefix,
        expected_value=expected_value,
        reject_status=reject_status,
    )


def _parse_sink(raw: Any, path: str) -> TwinSinkSpec | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise TwinContractError(path, f"must be an object, got {type(raw).__name__}")
    sink_type = _require_str(raw, "type", f"{path}.type").lower()
    if sink_type not in VALID_SINK_TYPES:
        raise TwinContractError(
            f"{path}.type",
            f"unsupported sink type {sink_type!r}; expected one of {sorted(VALID_SINK_TYPES)}",
        )
    trigger_pattern = str(raw.get("trigger_pattern") or "")
    if trigger_pattern:
        try:
            re.compile(trigger_pattern)
        except re.error as exc:
            raise TwinContractError(f"{path}.trigger_pattern", f"invalid regex: {exc}") from exc
    canary_status = raw.get("canary_status", 200)
    if not isinstance(canary_status, int) or isinstance(canary_status, bool) or not (100 <= canary_status <= 599):
        raise TwinContractError(f"{path}.canary_status", "must be an HTTP status code (100-599)")
    canary_body = str(raw.get("canary_body") or "")
    canary_headers = _parse_headers_dict(raw.get("canary_headers"), f"{path}.canary_headers")
    json_path = str(raw.get("json_path") or raw.get("path") or "data").strip() or "data"
    raw_count = raw.get("json_item_count", 0)
    if not isinstance(raw_count, int) or isinstance(raw_count, bool) or raw_count < 0:
        raise TwinContractError(f"{path}.json_item_count", "must be a non-negative integer")
    return TwinSinkSpec(
        type=sink_type,
        trigger_pattern=trigger_pattern,
        canary_body=canary_body,
        canary_status=canary_status,
        canary_headers=canary_headers,
        json_path=json_path,
        json_item_count=raw_count,
    )


def _parse_route(raw: Any, path: str) -> TwinRoute:
    if not isinstance(raw, dict):
        raise TwinContractError(path, f"must be an object, got {type(raw).__name__}")
    route_path = _require_str(raw, "path", f"{path}.path")
    if not route_path.startswith("/"):
        raise TwinContractError(f"{path}.path", "route path must start with '/'")

    raw_methods = raw.get("methods")
    if raw_methods is None:
        single = raw.get("method", "GET")
        raw_methods = [single]
    if not isinstance(raw_methods, list) or not raw_methods:
        raise TwinContractError(f"{path}.methods", "must be a non-empty list of HTTP methods")
    methods: list[str] = []
    for idx, m in enumerate(raw_methods):
        if not isinstance(m, str) or m.strip().upper() not in VALID_HTTP_METHODS:
            raise TwinContractError(
                f"{path}.methods[{idx}]",
                f"invalid HTTP method {m!r}; expected one of {sorted(VALID_HTTP_METHODS)}",
            )
        methods.append(m.strip().upper())

    carrier = str(raw.get("param_carrier") or "query").strip().lower()
    if carrier not in VALID_PARAM_CARRIERS:
        raise TwinContractError(
            f"{path}.param_carrier",
            f"unsupported param_carrier {carrier!r}; expected one of {sorted(VALID_PARAM_CARRIERS)}",
        )
    param_name = str(raw.get("param_name") or "q").strip()
    if not param_name:
        raise TwinContractError(f"{path}.param_name", "must be a non-empty string")

    default_status = raw.get("default_status", 200)
    if not isinstance(default_status, int) or isinstance(default_status, bool) or not (100 <= default_status <= 599):
        raise TwinContractError(f"{path}.default_status", "must be an HTTP status code (100-599)")
    default_body = str(raw.get("default_body", '{"data": []}'))
    default_headers = _parse_headers_dict(
        raw.get("default_headers", {"Content-Type": "application/json"}),
        f"{path}.default_headers",
    )
    auth = _parse_auth(raw.get("auth"), f"{path}.auth")
    sink = _parse_sink(raw.get("sink"), f"{path}.sink")
    return TwinRoute(
        path=route_path,
        methods=tuple(dict.fromkeys(methods)),
        param_carrier=carrier,
        param_name=param_name,
        auth=auth,
        sink=sink,
        default_status=default_status,
        default_body=default_body,
        default_headers=default_headers,
    )


def _parse_rewrite(raw: Any, path: str) -> TwinRewrite:
    if not isinstance(raw, dict):
        raise TwinContractError(path, f"must be an object, got {type(raw).__name__}")
    pattern = _require_str(raw, "pattern", f"{path}.pattern")
    replacement = _require_str(raw, "replacement", f"{path}.replacement", allow_empty=True)
    kind = str(raw.get("kind") or "prefix").strip().lower()
    if kind not in VALID_REWRITE_KINDS:
        raise TwinContractError(
            f"{path}.kind",
            f"unsupported rewrite kind {kind!r}; expected one of {sorted(VALID_REWRITE_KINDS)}",
        )
    if kind == "regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            raise TwinContractError(f"{path}.pattern", f"invalid regex: {exc}") from exc
    return TwinRewrite(pattern=pattern, replacement=replacement, kind=kind)


def validate_twin_contract(data: dict[str, Any]) -> TwinContract:
    """Validate a raw dictionary into a strongly typed ``TwinContract``."""
    if not isinstance(data, dict):
        raise TwinContractError("$", f"contract root must be an object, got {type(data).__name__}")
    contract_id = _require_str(data, "contract_id", "contract_id")

    raw_routes = data.get("routes")
    if not isinstance(raw_routes, list) or not raw_routes:
        raise TwinContractError("routes", "must be a non-empty list of route definitions")
    routes = tuple(_parse_route(item, f"routes[{i}]") for i, item in enumerate(raw_routes))

    raw_rewrites = data.get("rewrites") or []
    if not isinstance(raw_rewrites, list):
        raise TwinContractError("rewrites", "must be a list of rewrite rules")
    rewrites = tuple(_parse_rewrite(item, f"rewrites[{i}]") for i, item in enumerate(raw_rewrites))

    waf_mode = str(data.get("waf_mode") or "block").strip().lower()
    if waf_mode not in VALID_WAF_MODES:
        raise TwinContractError(
            "waf_mode",
            f"unsupported waf_mode {waf_mode!r}; expected one of {sorted(VALID_WAF_MODES)}",
        )

    raw_rules = data.get("waf_rules") or []
    if not isinstance(raw_rules, list):
        raise TwinContractError("waf_rules", "must be a list of rule strings")
    waf_rules: list[str] = []
    for idx, rule in enumerate(raw_rules):
        if not isinstance(rule, str) or not rule.strip():
            raise TwinContractError(f"waf_rules[{idx}]", "must be a non-empty string")
        waf_rules.append(rule.strip())

    raw_stages = data.get("supported_stages") or ["waf_bypass", "initial_access"]
    if not isinstance(raw_stages, list) or not raw_stages:
        raise TwinContractError("supported_stages", "must be a non-empty list of kill-chain stages")
    stages: list[KillChainStage] = []
    for idx, st in enumerate(raw_stages):
        if not isinstance(st, str):
            raise TwinContractError(f"supported_stages[{idx}]", "must be a string")
        try:
            stages.append(KillChainStage(st.strip().lower()))
        except ValueError as exc:
            raise TwinContractError(
                f"supported_stages[{idx}]",
                f"unknown KillChainStage {st!r}",
            ) from exc

    waf_host_header = str(data.get("waf_host_header") or "").strip()
    description = str(data.get("description") or "").strip()
    return TwinContract(
        contract_id=contract_id,
        routes=routes,
        rewrites=rewrites,
        waf_mode=waf_mode,
        waf_rules=tuple(waf_rules),
        supported_stages=tuple(dict.fromkeys(stages)),
        waf_host_header=waf_host_header,
        description=description,
    )


def load_twin_contract(source: dict[str, Any] | str | Path) -> TwinContract:
    """Load and validate a ``TwinContract`` from a dict or JSON file path."""
    if isinstance(source, dict):
        return validate_twin_contract(source)
    path = Path(source)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TwinContractError("$", f"failed to read twin contract {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise TwinContractError("$", f"contract file {path} must contain a JSON object")
    return validate_twin_contract(raw)


def contract_from_probe_profile(
    profile: LiveProbeProfile,
    *,
    rewrites: tuple[TwinRewrite, ...] = (),
    waf_rules: tuple[str, ...] = (),
    waf_mode: str = "block",
) -> TwinContract:
    """Derive a deterministic ``TwinContract`` directly from a ``LiveProbeProfile`` (S1-7)."""
    routes: list[TwinRoute] = []
    seen_keys: set[tuple[str, str]] = set()
    for probe in profile.probes:
        if probe.is_wildcard:
            continue
        key = (probe.entry_point, probe.method.upper())
        if key in seen_keys:
            continue
        seen_keys.add(key)

        sink_cfg = probe.sink or {}
        sink_type = str(sink_cfg.get("type") or "body_regex").strip().lower()
        param_name = next(iter(probe.params.keys()), "q")
        carrier = "body" if probe.body is not None else "query"

        # Derive a safe, deterministic trigger pattern from the probe's payload.
        sample_payload = str(probe.params.get(param_name) or probe.body or "")
        trigger_pattern = re.escape(sample_payload) if sample_payload else ""

        sink_spec: TwinSinkSpec
        if sink_type == "json_min_items":
            json_path = str(sink_cfg.get("path") or "data")
            min_items = int(sink_cfg.get("value") or 1)
            sink_spec = TwinSinkSpec(
                type="json_min_items",
                trigger_pattern=trigger_pattern,
                canary_status=200,
                json_path=json_path,
                json_item_count=max(min_items + 2, 6),
                canary_headers={"Content-Type": "application/json"},
            )
        elif sink_type == "body_regex":
            marker = str(sink_cfg.get("value") or "WALLFACER_TWIN_CANARY")
            # Strip regex escapes to produce a literal marker string that matches the regex.
            literal_marker = re.sub(r"\\(.)", r"\1", marker)
            sink_spec = TwinSinkSpec(
                type="body_regex",
                trigger_pattern=trigger_pattern,
                canary_status=500 if "ERROR" in literal_marker.upper() else 200,
                canary_body=f"twin-canary-sink: {literal_marker}",
                canary_headers={"Content-Type": "text/plain"},
            )
        elif sink_type == "status_in":
            statuses = sink_cfg.get("value") or [302]
            first_status = int(statuses[0]) if isinstance(statuses, list) and statuses else 302
            sink_spec = TwinSinkSpec(
                type="status_in",
                trigger_pattern=trigger_pattern,
                canary_status=first_status,
                canary_body="",
                canary_headers={"Location": "http://127.0.0.1/"},
            )
        else:
            sink_spec = TwinSinkSpec(
                type="canary_echo",
                trigger_pattern=trigger_pattern,
                canary_status=200,
                canary_body="WALLFACER_TWIN_CANARY",
                canary_headers={"Content-Type": "text/plain"},
            )

        routes.append(
            TwinRoute(
                path=probe.entry_point,
                methods=(probe.method.upper(),),
                param_carrier=carrier,
                param_name=param_name,
                sink=sink_spec,
            )
        )

    if not routes:
        routes.append(TwinRoute(path="/", methods=("GET",)))

    return TwinContract(
        contract_id=f"twin-from-{profile.profile_id}",
        routes=tuple(routes),
        rewrites=rewrites,
        waf_mode=waf_mode,
        waf_rules=waf_rules,
        waf_host_header=profile.waf_host_header,
        description=f"Auto-derived L1 twin contract from LiveProbeProfile '{profile.profile_id}'",
    )
