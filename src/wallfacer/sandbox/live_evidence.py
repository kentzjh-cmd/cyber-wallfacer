"""Evidence and HTTP receipt assembly for the live verification sandbox.

Every replayed probe produces one evidence per channel (WAF entry, direct
target, comparison and the optional role differential). When receipts are
recorded, the evidence carries the receipt reference, so a gate verdict can be
verified against the recorded HTTP corpus instead of an unquotable summary.
"""

from __future__ import annotations

from typing import Any

from wallfacer.guardrails import LiteralSecretRedactor
from wallfacer.models import Evidence
from wallfacer.sandbox.probe_profile import (
    BODY_SNIPPET_LIMIT,
    LiveProbe,
    ProbeResponse,
    _redact_url,
)
from wallfacer.sandbox.receipt import HttpReceiptStore, build_http_receipt


def build_evidences(
    result: dict[str, Any],
    secret_redactor: LiteralSecretRedactor,
) -> tuple[Evidence, ...]:
    """Build the evidence tuple of a probe execution."""
    probe: LiveProbe = result["probe"]
    waf_response: ProbeResponse = result["waf_response"]
    direct_response: ProbeResponse = result["direct_response"]
    redactor = secret_redactor

    waf_snippet = redactor.redact_text(waf_response.body[:BODY_SNIPPET_LIMIT])
    direct_snippet = redactor.redact_text(direct_response.body[:BODY_SNIPPET_LIMIT])
    waf_err = redactor.redact_text(waf_response.error) if waf_response.error else ""
    direct_err = redactor.redact_text(direct_response.error) if direct_response.error else ""
    event_id = result["event_id"]

    # A receipt is recorded for every reachable channel, so the matching
    # evidence must carry a verbatim quote of the receipt corpus. The corpus
    # always starts with the status line, which the redactor never touches.
    # The quote does not depend on the event id: a WAF that answers with an event id
    # keeps that id as its raw reference, but the evidence must still be quotable,
    # so that attaching a receipt to it can never produce an unverifiable evidence.
    waf_quote = f' quote="HTTP {waf_response.status}"' if waf_response.ok else ""
    direct_quote = f' quote="HTTP {direct_response.status}"' if direct_response.ok else ""
    waf_summary = (
        f"WAF entry unreachable ({waf_err or 'status=' + str(waf_response.status)}); "
        f"probe={probe.probe_id}"
        if not waf_response.ok
        else (
            f"WAF entry answered {waf_response.status} "
            f"({result['block_reason']}); probe={probe.probe_id}"
            + (f"; event_id={event_id}" if event_id else "")
            + waf_quote
        )
    )
    direct_summary = (
        f"Direct target unreachable ({direct_err or 'status=' + str(direct_response.status)}); "
        f"probe={probe.probe_id}"
        if not direct_response.ok
        else (
            f"Direct target answered {direct_response.status}; "
            f"sink_triggered={result['sink_triggered']} ({result['sink_reason']})"
            + direct_quote
        )
    )
    transport_ok = bool(result.get("transport_ok", waf_response.ok and direct_response.ok))
    compare_summary = (
        f"waf_blocked={result['waf_blocked']}, "
        f"sink_triggered={result['sink_triggered']}; "
        + ("" if transport_ok else f"transport_error={redactor.redact_text(str(result.get('transport_error', '')))!r}; ")
        + f"waf_body={waf_snippet!r}; direct_body={direct_snippet!r}"
    )

    evidences: list[Evidence] = [
        Evidence(
            source="live-target-probe:waf",
            location=_redact_url(waf_response.url, redactor),
            summary=waf_summary,
            raw_ref=event_id or None,
        ),
        Evidence(
            source="live-target-probe:direct",
            location=_redact_url(direct_response.url, redactor),
            summary=direct_summary,
        ),
        Evidence(
            source="live-target-probe:compare",
            location=f"{probe.probe_id}@{probe.entry_point}",
            summary=compare_summary,
        ),
    ]
    role_diff = result.get("role_diff")
    if isinstance(role_diff, dict):
        evidences.append(
            Evidence(
                source="live-target-probe:role-diff",
                location=f"{probe.probe_id}@{probe.entry_point}",
                summary=(
                    f"baseline={role_diff.get('baseline_auth_profile')} "
                    f"(HTTP {role_diff.get('baseline_status')}) vs "
                    f"attacker={role_diff.get('attacker_auth_profile')} "
                    f"(HTTP {role_diff.get('attacker_status')}); "
                    f"bypass_confirmed={role_diff.get('bypass_confirmed')}"
                ),
            )
        )
    return tuple(evidences)


def record_receipts(
    probe: LiveProbe,
    result: dict[str, Any],
    receipt_store: HttpReceiptStore | None,
    redactor: LiteralSecretRedactor,
    *,
    chain_id: str,
    gate_id: str = "gate-p3-waf",
) -> tuple[str | None, str | None]:
    """Record the HTTP receipts of every reachable channel of one probe."""
    if receipt_store is None:
        return None, None
    waf_response: ProbeResponse = result["waf_response"]
    direct_response: ProbeResponse = result["direct_response"]
    waf_ref: str | None = None
    direct_ref: str | None = None
    if waf_response.ok:
        waf_receipt = build_http_receipt(
            method=probe.method,
            url=waf_response.url,
            status_code=waf_response.status,
            request_headers=probe.headers,
            request_body=probe.body,
            response_headers=waf_response.headers,
            response_body_snippet=waf_response.body,
            channel="waf",
            chain_id=chain_id,
            gate_id=gate_id,
            # The workspace redactor masks the literal secret values (an
            # opaque login-state token cannot be matched by a regex), so
            # they never reach the persisted receipt.
            redactor=redactor,
        )
        waf_ref = receipt_store.save(waf_receipt)
    if direct_response.ok:
        direct_receipt = build_http_receipt(
            method=probe.method,
            url=direct_response.url,
            status_code=direct_response.status,
            request_headers=probe.headers,
            request_body=probe.body,
            response_headers=direct_response.headers,
            response_body_snippet=direct_response.body,
            channel="direct",
            chain_id=chain_id,
            gate_id=gate_id,
            redactor=redactor,
        )
        direct_ref = receipt_store.save(direct_receipt)
    return waf_ref, direct_ref


def attach_receipt_refs(
    evidences: list[Evidence],
    waf_ref: str | None,
    direct_ref: str | None,
) -> list[Evidence]:
    """Attach the recorded receipt references to the matching evidence."""
    if waf_ref is None and direct_ref is None:
        return evidences
    updated: list[Evidence] = []
    for ev in evidences:
        ref = ev.raw_ref
        summary = ev.summary
        if ev.source.endswith(":waf") and waf_ref is not None:
            if ref is not None and not ref.startswith("receipt:") and ref not in summary:
                summary = f"{summary} (event_id={ref})"
            ref = waf_ref
        elif ev.source.endswith(":direct") and direct_ref is not None and ref is None:
            ref = direct_ref
        if ref != ev.raw_ref or summary != ev.summary:
            updated.append(
                Evidence(
                    source=ev.source,
                    location=ev.location,
                    summary=summary,
                    raw_ref=ref,
                )
            )
        else:
            updated.append(ev)
    return updated


__all__ = [
    "attach_receipt_refs",
    "build_evidences",
    "record_receipts",
]
