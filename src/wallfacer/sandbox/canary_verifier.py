"""Stage 3 deterministic Canary full-response differential verifier (PR-3).

Zero LLM tokens, hard-capped at ``MAX_CANARY_VERIFIER_REQUESTS = 40`` HTTP
requests to catch CWE-639 BOLA/IDOR leaks missed by primary-field diffs:
1. **Canary Full-Response Scan**: Seed/extract a privileged marker, query
   search/list endpoints as low-privilege or anonymous callers, and scan the
   entire raw response body and headers.
2. **Parameter Domain Confusion**: Cross-inject the oracle's principal ID into
   auxiliary non-``userId`` query params on denied object-read routes.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from wallfacer.models import VulnType

MAX_CANARY_VERIFIER_REQUESTS = 40
DEFAULT_CANARY_MAX_REQUESTS = 32
_LOG = logging.getLogger(__name__)
_NON_AUTH_QUERY_PARAMS = frozenset({
    "limit", "offset", "page", "size", "per_page", "sort", "sort_column",
    "asc", "desc", "order", "lang", "locale", "format", "callback", "fields",
    "userid", "user_id", "uid",
})
_ID_PARAM_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]+)?\}|:([A-Za-z_][A-Za-z0-9_]*)")
_WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9]{6,64}")
_DESC_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{6,64}")
_DENIED_STATUSES = frozenset({401, 403, 404})
_ANON_NAMES = frozenset({"anonymous", "anon", "none", "unauthenticated"})
_SKIP_PRINCIPALS = _ANON_NAMES | frozenset({"true", "false", "null"})
_TITLE_KEYS = frozenset({"title", "name", "subject", "label"})
_DESC_KEYS = frozenset({"description", "summary", "body", "content"})
_REDACTED_PLACEHOLDER_RE = re.compile(r"\[REDACTED[^\]]*\]")


@dataclass(frozen=True, slots=True)
class CanaryRouteTarget:
    """Minimal route specification consumed by the Canary differential verifier."""

    method: str
    path: str
    path_params: tuple[str, ...] = ()
    query_params: tuple[str, ...] = ()
    is_write: bool = False
    is_search_or_list: bool = False


@dataclass(frozen=True, slots=True)
class CanaryFinding:
    """Verified differential finding backed by real HttpReceipt IDs and quotes."""

    vuln_type: VulnType
    kind: str
    title: str
    path: str
    method: str
    auth_profile: str
    oracle_profile: str
    receipt_ids: tuple[str, ...]
    verbatim_quote: str
    detail: str
    cwe: str = "CWE-639"

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "vuln_type": self.vuln_type.value, "receipt_ids": list(self.receipt_ids)}


@dataclass(frozen=True, slots=True)
class CanaryVerificationReport:
    """Outcome summary of one zero-LLM Stage 3 Canary verification pass."""

    findings: tuple[CanaryFinding, ...] = ()
    requests_sent: int = 0
    canary_markers: tuple[str, ...] = ()
    principal_identifiers: tuple[str, ...] = ()
    skipped_reason: str = ""

    def to_summary_list(self) -> list[dict[str, Any]]:
        return [f.to_dict() for f in self.findings]


class _RequestBudget:
    def __init__(self, limit: int) -> None:
        self.limit = max(0, min(int(limit), MAX_CANARY_VERIFIER_REQUESTS))
        self.sent = 0

    def can_send(self) -> bool:
        return self.sent < self.limit

    def send(self, session: Any, label: str, **kwargs: Any) -> Any:
        if not self.can_send():
            return None
        self.sent += 1
        try:
            return session.request(**kwargs)
        except Exception as exc:
            _LOG.debug("canary %s failed: %s", label, exc)
            return None


def _select_profiles(available_profiles: Sequence[str], profile_tiers: Mapping[str, str] | None) -> tuple[str, tuple[str, ...]]:
    tiers = {str(k): str(v).lower() for k, v in (profile_tiers or {}).items()}
    clean = [str(p).strip() for p in available_profiles if str(p).strip()]
    if not clean:
        return "", ()
    privileged = [p for p in clean if tiers.get(p) == "privileged"]
    non_anon = [p for p in clean if p.lower() not in _ANON_NAMES]
    if not privileged and not non_anon:
        return "", ()
    oracle = privileged[0] if privileged else non_anon[0]
    low_priv = [p for p in non_anon if p != oracle and tiers.get(p) != "privileged"]
    # Return oracle and all low_priv candidates (capped at 3) so a locked account falls through.
    return oracle, tuple(low_priv[:3])


def _searchable_text(session: Any, step_rec: Any) -> str:
    rid = str(getattr(step_rec, "receipt_id", "") or "")
    if rid:
        try:
            rcpt = session.receipt_resolver()(rid)
            if rcpt is not None and hasattr(rcpt, "searchable_response_text") and (txt := str(rcpt.searchable_response_text() or "")):
                return txt
        except Exception as exc:
            _LOG.debug("receipt lookup failed: %s", exc)
    body = str(getattr(step_rec, "body_snippet", "") or "")
    hdrs = getattr(step_rec, "response_headers", ()) or ()
    hdr_text = "\n".join(f"{k}: {v}" for k, v in hdrs) if isinstance(hdrs, (list, tuple)) else ""
    return f"{hdr_text}\n{body}" if hdr_text else body


def _extract_verbatim_quote(searchable: str, needle: str, *, radius: int = 24) -> str:
    # Mask [REDACTED...] placeholders with equal-length spaces so redaction labels never self-match.
    masked = _REDACTED_PLACEHOLDER_RE.sub(lambda m: " " * len(m.group(0)), searchable)
    idx = masked.lower().find(needle.lower())
    return "" if idx < 0 else searchable[max(0, idx - radius) : min(len(searchable), idx + len(needle) + radius)].strip()


def _extract_json_ids_and_tokens(body: str) -> tuple[list[str], list[str], list[str]]:
    ids: list[str] = []
    principals: list[str] = []
    title_tokens: list[str] = []
    desc_tokens: list[str] = []
    if not (stripped := body.lstrip()).startswith(("{", "[")):
        return ids, principals, []
    try:
        parsed = json.loads(stripped)
    except (ValueError, TypeError):
        return ids, principals, []

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    sv = str(v).strip()
                    if kl in {"id", "object_id", "item_id", "doc_id", "document_id"} and sv and sv not in ids and len(ids) < 5:
                        ids.append(sv)
                    elif kl in {"username", "user", "login", "owner", "creator", "principal"} and sv and sv.lower() not in _SKIP_PRINCIPALS:
                        if sv not in principals and len(principals) < 4:
                            principals.append(sv)
                    elif isinstance(v, str) and kl in _TITLE_KEYS:
                        title_tokens.extend(t for t in _WORD_TOKEN_RE.findall(sv) if t not in title_tokens and len(title_tokens) < 8)
                    elif isinstance(v, str) and kl in _DESC_KEYS:
                        desc_tokens.extend(t for t in _DESC_TOKEN_RE.findall(sv) if t not in desc_tokens and len(desc_tokens) < 6)
                else:
                    _walk(v)
        elif isinstance(obj, list):
            for item in obj[:10]:
                _walk(item)

    _walk(parsed)
    merged = list(dict.fromkeys([*title_tokens, *desc_tokens]))
    return ids, principals, merged


def _is_denied_or_empty(status_code: int, body: str) -> bool:
    return status_code in _DENIED_STATUSES or status_code < 200 or status_code >= 300 or body.strip() in {"", "{}", "[]", "null"}


def _pick_search_param(route: CanaryRouteTarget) -> str:
    for q in route.query_params:
        if any(tok in q.lower() for tok in ("search", "query", "q", "filter", "keyword", "term")):
            return q
    return next((q for q in route.query_params if q.lower() not in _NON_AUTH_QUERY_PARAMS), "search")


def _resource_prefix(path: str) -> str:
    clean = _ID_PARAM_RE.sub("", path.split("?", 1)[0]).strip("/")
    parts = [p for p in clean.split("/") if p and p.lower() not in {"list", "search", "query", "find"}]
    return "/" + "/".join(parts) if parts else "/"


def _pick_aux_params(route: CanaryRouteTarget) -> list[str]:
    return list(dict.fromkeys(q for q in route.query_params if q.lower() not in _NON_AUTH_QUERY_PARAMS))[:2]


def run_canary_differential_verifier(
    http_session: Any,
    routes: Sequence[CanaryRouteTarget],
    available_profiles: Sequence[str],
    *,
    profile_tiers: Mapping[str, str] | None = None,
    max_requests: int = DEFAULT_CANARY_MAX_REQUESTS,
    canary_marker: str | None = None,
    allow_seed_write: bool = True,
) -> CanaryVerificationReport:
    """Run zero-LLM canary full-response and parameter-confusion checks in O(10) requests."""
    if http_session is None or not routes:
        return CanaryVerificationReport(skipped_reason="missing_session_or_routes")
    oracle, low_priv_candidates = _select_profiles(available_profiles, profile_tiers)
    if not oracle:
        return CanaryVerificationReport(skipped_reason="insufficient_auth_profiles")

    budget = _RequestBudget(max_requests)
    marker = str(canary_marker or f"wfcanary{secrets.token_hex(4)}")
    markers: list[str] = []
    object_ids: list[str] = []
    principal_ids: list[str] = [oracle]
    findings: list[CanaryFinding] = []
    seen_keys: set[tuple[str, str, str]] = set()
    working_low_priv = ""

    detail_routes = sorted((r for r in routes if r.method.upper() == "GET" and _ID_PARAM_RE.search(r.path)), key=lambda r: (-len(_pick_aux_params(r)), r.path))
    detail_prefixes = {_resource_prefix(r.path) for r in detail_routes}
    list_routes = sorted(
        (r for r in routes if not r.is_write and r.method.upper() == "GET" and not _ID_PARAM_RE.search(r.path) and (r.is_search_or_list or r.query_params)),
        key=lambda r: (0 if _resource_prefix(r.path) in detail_prefixes else 1, 0 if r.is_search_or_list else 1, -len(r.query_params), r.path),
    )
    write_routes = sorted(
        (r for r in routes if (r.is_write or r.method.upper() in {"POST", "PUT"}) and not _ID_PARAM_RE.search(r.path)),
        key=lambda r: (0 if _resource_prefix(r.path) in detail_prefixes else 1, r.path),
    )

    # Track discovered objects & private markers paired by resource prefix.
    seeded_prefix = ""
    resource_state: dict[str, tuple[list[str], list[str]]] = {}

    # 1. Seed a private canary object as oracle (if write permitted & route exists).
    if allow_seed_write and write_routes and budget.can_send():
        seed_r = write_routes[0]
        seed_m = seed_r.method.upper() if seed_r.method.upper() in {"POST", "PUT"} else "POST"
        seed_rec = budget.send(
            http_session, "seed", method=seed_m, path=seed_r.path,
            json_body={"title": marker, "name": marker, "description": marker}, auth_profile=oracle, session_id="canary-seed",
        )
        if seed_rec is not None and 200 <= int(getattr(seed_rec, "status_code", 0)) < 300:
            markers.append(marker)
            seeded_prefix = _resource_prefix(seed_r.path)
            s_ids, s_principals, _ = _extract_json_ids_and_tokens(str(getattr(seed_rec, "body_snippet", "") or ""))
            object_ids.extend(i for i in s_ids if i not in object_ids)
            principal_ids.extend(p for p in s_principals if p not in principal_ids)
            resource_state[seeded_prefix] = (list(s_ids), [marker])

    # 2. Passive differential canary discovery across top 4 list routes (oracle vs working low_priv).
    for lr in list_routes[:4]:
        if not budget.can_send():
            break
        o_rec = budget.send(http_session, "oracle", method="GET", path=lr.path, auth_profile=oracle, session_id="canary-oracle")
        if o_rec is None or not (200 <= int(getattr(o_rec, "status_code", 0)) < 300):
            continue
        o_ids, o_principals, o_tokens = _extract_json_ids_and_tokens(str(getattr(o_rec, "body_snippet", "") or ""))
        object_ids.extend(i for i in o_ids if i not in object_ids)
        principal_ids.extend(p for p in o_principals if p not in principal_ids)
        pref = _resource_prefix(lr.path)
        diff_tokens: list[str] = []
        if not markers and o_tokens:
            a_body = ""
            if working_low_priv:
                a_rec = budget.send(http_session, "baseline", method="GET", path=lr.path, auth_profile=working_low_priv, session_id="canary-baseline")
                a_body = str(getattr(a_rec, "body_snippet", "") or "").lower() if a_rec is not None else ""
            else:
                for cand in low_priv_candidates:
                    a_rec = budget.send(http_session, "baseline", method="GET", path=lr.path, auth_profile=cand, session_id="canary-baseline")
                    if a_rec is not None and 200 <= int(getattr(a_rec, "status_code", 0)) < 300:
                        working_low_priv = cand
                        a_body = str(getattr(a_rec, "body_snippet", "") or "").lower()
                        break
            principal_low = {p.lower() for p in principal_ids}
            diff_tokens = [t for t in o_tokens if t.lower() not in a_body and t.lower() not in principal_low][:2]
            if not diff_tokens:
                diff_tokens = [t for t in o_tokens if t.lower() not in a_body][:2]
            markers.extend(diff_tokens)
        if o_ids or diff_tokens:
            prev_ids, prev_toks = resource_state.get(pref, ([], []))
            resource_state[pref] = (
                list(dict.fromkeys([*prev_ids, *o_ids])),
                list(dict.fromkeys([*prev_toks, *diff_tokens])),
            )
        if markers and object_ids and pref in resource_state:
            break

    active_low = working_low_priv or (low_priv_candidates[0] if low_priv_candidates else "")
    attackers: tuple[str, ...] = ("anonymous", active_low) if active_low else ("anonymous",)
    principal_ids, markers = list(dict.fromkeys(principal_ids))[:2], list(dict.fromkeys(markers))[:2]
    target_oid = object_ids[0] if object_ids else ""

    # 3. Detector 1: Canary full-response substring scan across search/list endpoints.
    if markers:
        for route in list_routes[:5]:
            pref = _resource_prefix(route.path)
            pref_toks = (resource_state.get(pref) or ([], []))[1]
            active_marker = pref_toks[0] if pref_toks else markers[0]
            prefix = active_marker[:6] if len(active_marker) > 6 else active_marker
            qparam = _pick_search_param(route)
            for attacker in attackers:
                rec = budget.send(http_session, "scan", method="GET", path=route.path, params={qparam: prefix}, auth_profile=attacker, session_id="canary-scan")
                if rec is None or int(getattr(rec, "status_code", 0)) != 200:
                    continue
                searchable = _searchable_text(http_session, rec)
                quote = _extract_verbatim_quote(searchable, active_marker)
                rid = str(getattr(rec, "receipt_id", "") or "")
                fkey = ("canary_response_leak", route.path, qparam)
                if quote and rid and fkey not in seen_keys:
                    seen_keys.add(fkey)
                    findings.append(CanaryFinding(
                        VulnType.IDOR, "canary_response_leak", f"Cross-account canary leak in {route.path} via {qparam}",
                        route.path, "GET", attacker, oracle, (rid,), quote,
                        f"Caller '{attacker}' received privileged canary marker in response payload/headers when querying {qparam}.",
                    ))

    # 4. Detector 2: Low-noise parameter domain confusion on object-read routes.
    if target_oid and detail_routes:
        for route in detail_routes[:4]:
            aux_params = _pick_aux_params(route)
            if not aux_params:
                continue
            pref_ids, pref_toks = resource_state.get(_resource_prefix(route.path), ([], []))
            route_oid = pref_ids[0] if pref_ids else target_oid
            route_markers = pref_toks if pref_toks else markers
            concrete = _ID_PARAM_RE.sub(route_oid, route.path, count=1)
            for attacker in attackers:
                base_rec = budget.send(http_session, "confusion-base", method="GET", path=concrete, auth_profile=attacker, session_id="canary-confusion-base")
                if base_rec is None:
                    continue
                base_status, base_body = int(getattr(base_rec, "status_code", 0)), str(getattr(base_rec, "body_snippet", "") or "")
                if not _is_denied_or_empty(base_status, base_body):
                    continue
                base_rid = str(getattr(base_rec, "receipt_id", "") or "")
                for aux in aux_params:
                    for principal in principal_ids:
                        probe = budget.send(
                            http_session, "confusion", method="GET", path=concrete, params={aux: principal},
                            auth_profile=attacker, session_id="canary-confusion",
                        )
                        if probe is None or int(getattr(probe, "status_code", 0)) != 200:
                            continue
                        if _is_denied_or_empty(200, str(getattr(probe, "body_snippet", "") or "")):
                            continue
                        searchable = _searchable_text(http_session, probe)
                        masked = _REDACTED_PLACEHOLDER_RE.sub(lambda m: " " * len(m.group(0)), searchable).lower()
                        needle = next((c for c in (*route_markers, route_oid) if c and c.lower() in masked), "")
                        if not needle:
                            continue
                        quote, probe_rid = _extract_verbatim_quote(searchable, needle), str(getattr(probe, "receipt_id", "") or "")
                        fkey = ("param_domain_confusion", route.path, aux)
                        if quote and probe_rid and fkey not in seen_keys:
                            seen_keys.add(fkey)
                            findings.append(CanaryFinding(
                                VulnType.IDOR, "param_domain_confusion", f"Parameter domain confusion on {route.path} via ?{aux}=",
                                concrete, "GET", attacker, oracle, (base_rid, probe_rid) if base_rid else (probe_rid,), quote,
                                f"Baseline HTTP {base_status} for '{attacker}' bypassed to HTTP 200 when supplying {aux}=<oracle_principal>.",
                            ))
                            break

    return CanaryVerificationReport(tuple(findings), budget.sent, tuple(markers), tuple(principal_ids))


__all__ = [
    "DEFAULT_CANARY_MAX_REQUESTS", "MAX_CANARY_VERIFIER_REQUESTS", "CanaryFinding",
    "CanaryRouteTarget", "CanaryVerificationReport", "run_canary_differential_verifier",
]
