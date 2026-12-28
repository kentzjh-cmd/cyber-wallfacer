"""Unified stateful HTTP session request, diff, reset, and closure replay actions."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from wallfacer.guardrails import ToolInputError
from wallfacer.models import Evidence, EvidenceGrade, GraphProvenance, NodeType, SecurityNode
from wallfacer.service.actions.contracts import ActionResult, HttpSessionRunner


def _extract_body_text(payload: Mapping[str, Any]) -> str:
    """Return the redacted response body from a SessionStepRecord or HttpReceipt mapping."""
    for key in ("body_snippet", "response_body_snippet"):
        val = payload.get(key)
        if isinstance(val, str):
            return val
    return ""


def _extract_response_fields(body_text: str, specs: Mapping[str, Any]) -> dict[str, Any]:
    """Extract named fields from a redacted HTTP response body via json: or regex: specs."""
    parsed_json: Any = None
    json_attempted = False
    extracted: dict[str, Any] = {}
    for field_name, raw_spec in specs.items():
        name = str(field_name).strip()
        spec = str(raw_spec or "").strip()
        if not name or not spec:
            continue
        if spec.startswith("json:"):
            if not json_attempted:
                json_attempted = True
                try:
                    parsed_json = json.loads(body_text)
                except ValueError:
                    parsed_json = None
            cur = parsed_json
            for part in spec[5:].split("."):
                if isinstance(cur, Mapping) and part in cur:
                    cur = cur[part]
                elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                    cur = cur[int(part)]
                else:
                    cur = None
                    break
            extracted[name] = cur
        elif spec.startswith("regex:"):
            pattern = spec[6:]
            try:
                match = re.search(pattern, body_text)
            except re.error as exc:
                raise ToolInputError(f"Invalid regex in extract_fields[{name!r}]: {exc}") from exc
            if match is None:
                extracted[name] = None
            elif match.groups():
                extracted[name] = match.group(1)
            else:
                extracted[name] = match.group(0)
        else:
            raise ToolInputError(
                f"Unsupported extractor spec for {name!r}: {spec!r}. Use 'json:<path>' or 'regex:<pattern>'."
            )
    return extracted


def _find_first_diff_offset(excerpts_by_profile: Mapping[str, str]) -> int | None:
    """Return the earliest character offset where any two profile snippets diverge."""
    texts = list(excerpts_by_profile.values())
    if len(texts) < 2:
        return None
    baseline = texts[0]
    earliest: int | None = None
    for other in texts[1:]:
        if other == baseline:
            continue
        limit = min(len(baseline), len(other))
        idx = limit
        for pos in range(limit):
            if baseline[pos] != other[pos]:
                idx = pos
                break
        if earliest is None or idx < earliest:
            earliest = idx
    return earliest


def _validate_request_args(args: Mapping[str, Any]) -> tuple[str, Mapping[str, str] | None, Mapping[str, str] | None, str | None]:
    path = str(args.get("path") or "").strip()
    if not path:
        raise ToolInputError("'path' must be a non-empty string starting with '/'.")
    raw_params = args.get("params")
    if raw_params is not None and not isinstance(raw_params, Mapping):
        raise ToolInputError("'params' must be an object mapping strings to strings.")
    raw_headers = args.get("headers")
    if raw_headers is not None and not isinstance(raw_headers, Mapping):
        raise ToolInputError("'headers' must be an object mapping strings to strings.")
    raw_body = args.get("body")
    if raw_body is not None and not isinstance(raw_body, str):
        raise ToolInputError("'body' must be a string.")
    return path, raw_params, raw_headers, raw_body


def action_sandbox_request(
    session: HttpSessionRunner,
    args: Mapping[str, Any],
) -> ActionResult:
    """Send one stateful, sandbox-confined HTTP request and return a redacted receipt."""
    path, raw_params, raw_headers, raw_body = _validate_request_args(args)
    try:
        record = session.request(
            method=str(args.get("method") or "GET"),
            path=path,
            params=raw_params,
            headers=raw_headers,
            body=raw_body,
            json_body=args.get("json_body"),
            auth_profile=str(args.get("auth_profile") or ""),
            channel=str(args.get("channel") or ""),
            session_id=str(args.get("session_id") or "default"),
            chain_id=str(args.get("chain_id") or ""),
            gate_id=str(args.get("gate_id") or ""),
        )
    except (ValueError, RuntimeError) as exc:
        raise ToolInputError(str(exc)) from exc

    payload = record.to_dict() if hasattr(record, "to_dict") else dict(record)
    raw_extract = args.get("extract_fields")
    if raw_extract is not None:
        if not isinstance(raw_extract, Mapping):
            raise ToolInputError("'extract_fields' must be an object mapping names to extractor specs.")
        payload["extracted_fields"] = _extract_response_fields(_extract_body_text(payload), raw_extract)
    payload["steps_used"] = session.steps_used
    payload["steps_remaining"] = max(0, session.max_steps - session.steps_used)
    return ActionResult(
        data=payload,
        state_hint={"next_tool": "wallfacer_graph_write"},
        mutated_graph=False,
    )


def action_sandbox_diff_request(
    session: HttpSessionRunner,
    args: Mapping[str, Any],
) -> ActionResult:
    """Send one HTTP request across 2 to 5 auth_profiles and return a differential matrix."""
    path, raw_params, raw_headers, raw_body = _validate_request_args(args)
    raw_profiles = args.get("profiles")
    if not isinstance(raw_profiles, list) or len(raw_profiles) < 2 or len(raw_profiles) > 5:
        raise ToolInputError("'profiles' must be a list of 2 to 5 auth_profile names.")
    profiles = list(dict.fromkeys(str(p).strip() for p in raw_profiles if str(p).strip()))
    if len(profiles) < 2:
        raise ToolInputError(
            "'profiles' must contain at least 2 distinct non-empty auth_profile names."
        )

    per_profile: dict[str, dict[str, Any]] = {}
    status_codes: dict[str, int | None] = {}
    content_lengths: dict[str, int] = {}
    body_hashes: dict[str, str] = {}
    excerpts_by_profile: dict[str, str] = {}
    json_keys: dict[str, set[str]] = {}

    for profile in profiles:
        try:
            record = session.request(
                method=str(args.get("method") or "GET"),
                path=path,
                params=raw_params,
                headers=raw_headers,
                body=raw_body,
                json_body=args.get("json_body"),
                auth_profile=profile,
                channel=str(args.get("channel") or ""),
                session_id=str(args.get("session_id") or "diff"),
                chain_id=str(args.get("chain_id") or ""),
                gate_id=str(args.get("gate_id") or ""),
            )
        except (ValueError, RuntimeError) as exc:
            raise ToolInputError(f"Profile {profile!r} request failed: {exc}") from exc
        rec_dict = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        excerpt = _extract_body_text(rec_dict)
        excerpts_by_profile[profile] = excerpt
        status = rec_dict.get("status_code")
        status_codes[profile] = int(status) if isinstance(status, int) else None
        raw_resp_len = rec_dict.get("response_length")
        true_len = (
            int(raw_resp_len)
            if isinstance(raw_resp_len, int) and raw_resp_len > 0
            else len(excerpt)
        )
        content_lengths[profile] = true_len
        raw_hash = str(rec_dict.get("body_sha256") or "").strip()
        body_hash = raw_hash or hashlib.sha256(excerpt.encode("utf-8", errors="replace")).hexdigest()
        body_hashes[profile] = body_hash
        per_profile[profile] = {
            "receipt_id": rec_dict.get("receipt_id"),
            "raw_ref": rec_dict.get("raw_ref"),
            "status_code": status_codes[profile],
            "content_length": true_len,
            "body_sha256": body_hash[:16],
            "body_snippet": excerpt[:400],
        }
        try:
            parsed = json.loads(excerpt)
            if isinstance(parsed, dict):
                json_keys[profile] = {str(k) for k in parsed}
        except ValueError:
            pass

    unique_statuses = {s for s in status_codes.values() if s is not None}
    unique_hashes = {h for h in body_hashes.values() if h}
    body_diverged = len(unique_hashes) > 1
    lengths = list(content_lengths.values())
    all_keys = set().union(*json_keys.values()) if json_keys else set()
    json_key_diffs = (
        {p: sorted(all_keys - keys) for p, keys in json_keys.items() if all_keys - keys}
        if len(json_keys) >= 2
        else {}
    )
    first_diff_offset: int | None = None
    diff_excerpts: dict[str, str] = {}
    diff_beyond_snippet = False
    if body_diverged:
        first_diff_offset = _find_first_diff_offset(excerpts_by_profile)
        if first_diff_offset is not None:
            start = max(0, first_diff_offset - 40)
            end = start + 280
            diff_excerpts = {p: text[start:end] for p, text in excerpts_by_profile.items()}
        else:
            diff_beyond_snippet = True
    return ActionResult(
        data={
            "method": str(args.get("method") or "GET").upper(),
            "path": path,
            "profiles": profiles,
            "status_codes": status_codes,
            "content_lengths": content_lengths,
            "status_diverged": len(unique_statuses) > 1,
            "body_diverged": body_diverged,
            "length_spread": (max(lengths) - min(lengths)) if lengths else 0,
            "first_diff_offset": first_diff_offset,
            "diff_beyond_snippet": diff_beyond_snippet,
            "diff_excerpts": diff_excerpts,
            "json_missing_keys_by_profile": json_key_diffs,
            "per_profile": per_profile,
            "steps_used": session.steps_used,
            "steps_remaining": max(0, session.max_steps - session.steps_used),
        },
        state_hint={"next_tool": "wallfacer_graph_write"},
        mutated_graph=False,
    )


def action_sandbox_session_reset(
    session: HttpSessionRunner | None,
    args: Mapping[str, Any],
) -> ActionResult:
    """Clear stored cookies in a sandbox HTTP session (or all sessions)."""
    raw_sid = args.get("session_id")
    session_id = str(raw_sid).strip() if raw_sid is not None and str(raw_sid).strip() else None
    clear_history = bool(args.get("clear_history", False))
    if session is None:
        return ActionResult(
            data={
                "session_id": session_id or "*",
                "cleared_cookie_jars": 0,
                "cleared_steps": 0,
                "steps_used": 0,
                "steps_remaining": 0,
            }
        )
    return ActionResult(data=dict(session.reset(session_id=session_id, clear_history=clear_history)))


def action_replay_stateful_closure(
    session: HttpSessionRunner,
    args: Mapping[str, Any],
    *,
    store: Any = None,
    project_id: str = "default",
) -> ActionResult:
    """Replay a recorded multi-step attack + benign control sequence to prove closure."""
    attack_rids = args.get("attack_receipt_ids") or ()
    attack_steps = args.get("attack_steps") or ()
    benign_steps = args.get("benign_steps") or ()
    indicator = str(args.get("attack_indicator_quote") or "")
    finding_id = str(args.get("finding_id") or "").strip()
    try:
        result = session.replay_closure(
            attack_receipt_ids=attack_rids,
            attack_steps=attack_steps,
            attack_indicator_quote=indicator,
            benign_steps=benign_steps,
        )
    except (ValueError, RuntimeError) as exc:
        raise ToolInputError(str(exc)) from exc
    out = result.to_dict() if hasattr(result, "to_dict") else dict(result)
    replay_closed = bool(out.get("closed"))
    mutated = False

    if finding_id:
        out["finding_id"] = finding_id
        node = (
            store.get_node(finding_id, project_id=project_id)
            if store is not None and hasattr(store, "get_node")
            else None
        )
        if node is not None and node.node_type == NodeType.RUNTIME_OBSERVATION:
            promoted_id = str(node.attributes.get("promoted_node_id") or "").strip()
            if promoted_id and store is not None:
                promoted = store.get_node(promoted_id, project_id=project_id)
                if promoted is not None:
                    node = promoted
                    out["resolved_finding_id"] = promoted.node_id
        if node is None:
            out["closure_eligible"] = False
            out["closure_reason"] = "finding_not_found"
        elif (
            node.node_type == NodeType.RUNTIME_OBSERVATION
            or node.attributes.get("evidence_grade") != EvidenceGrade.CODE_ANCHORED.value
        ):
            out["closure_eligible"] = False
            out["closure_reason"] = "no_code_anchor"
        elif replay_closed:
            out["closure_eligible"] = True
            out["closure_reason"] = "verified_closed"
            if store is not None and hasattr(store, "upsert_node"):
                updated_attrs = dict(node.attributes)
                updated_attrs["closure_verified"] = True
                updated_attrs["closure_summary"] = str(out.get("summary") or "")
                closure_ev = Evidence(
                    source="sandbox:stateful-closure",
                    location=node.node_id,
                    summary=str(out.get("summary") or "Stateful closure replay verified"),
                )
                store.upsert_node(
                    SecurityNode(
                        node_id=node.node_id,
                        node_type=node.node_type,
                        layer=node.layer,
                        name=node.name,
                        attributes=updated_attrs,
                        evidence=tuple(node.evidence) + (closure_ev,),
                        project_id=project_id,
                        provenance=GraphProvenance.AGENT_ANCHORED,
                        review_status=node.review_status,
                    )
                )
                mutated = True
        else:
            out["closure_eligible"] = False
            out["closure_reason"] = "replay_not_closed"
    else:
        out["closure_eligible"] = False
        out["closure_reason"] = "unbound_finding"

    missing: list[str] = []
    if not out.get("attack_blocked"):
        missing.append("attack_blocked")
    if not out.get("control_passed"):
        missing.append("benign_control_pass")
    if not out.get("closure_eligible"):
        missing.append(str(out.get("closure_reason") or "code_anchor"))
    return ActionResult(
        data=out,
        state_hint={
            "epistemic_status": "verified" if out.get("closure_eligible") else "effective",
            "missing_for_closure": missing,
            "next_tool": "wallfacer_orient" if out.get("closure_eligible") else "wallfacer_closure",
        },
        mutated_graph=mutated,
    )


__all__ = [
    "_extract_body_text",
    "_extract_response_fields",
    "_find_first_diff_offset",
    "action_replay_stateful_closure",
    "action_sandbox_diff_request",
    "action_sandbox_request",
    "action_sandbox_session_reset",
]
