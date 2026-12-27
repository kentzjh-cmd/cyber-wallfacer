"""Probe execution against the live WAF entry point and the direct target.

The executor replays one probe twice - once through the WAF entry point and
once straight to the target - and derives the transport, block and sink
verdicts from both answers. The HTTP transport and the header resolution are
injected as callables, so the sandbox keeps its transport seam.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.sandbox.live_verdict import (
    classify_response,
    extract_matched_rule_ids,
    has_explicit_waf_block_signal,
)
from wallfacer.sandbox.probe_profile import (
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
    _redact_url,
    _validate_sink_spec,
    evaluate_sink,
)

if TYPE_CHECKING:
    from wallfacer.sandbox.auth_session import AuthSessionProvider


class ProbeRequester(Protocol):
    """Callable seam for the HTTP transport used by the probe executor."""

    def __call__(
        self,
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        host_header: str = "",
        timeout: int = 15,
    ) -> ProbeResponse: ...


class HeaderResolver(Protocol):
    """Callable seam that merges auth headers with the probe headers."""

    def __call__(
        self,
        probe_headers: dict[str, str],
        auth_profile: str = "",
        *,
        force_refresh: bool = False,
    ) -> dict[str, str]: ...


def execute_probe(
    probe: LiveProbe,
    profile: LiveProbeProfile,
    *,
    request: ProbeRequester,
    resolve_headers: HeaderResolver,
    auth_provider: AuthSessionProvider | None,
    redactor: LiteralSecretRedactor,
) -> dict[str, Any]:
    if profile is None:
        raise RuntimeError("LiveHttpSandbox requires a probe profile")

    effective_headers = resolve_headers(probe.headers, probe.auth_profile)
    waf_response = request(
        probe.method,
        profile.waf_base_url,
        probe.entry_point,
        probe.params,
        effective_headers,
        probe.body,
        host_header=profile.waf_host_header,
        timeout=profile.timeout,
    )
    direct_response = request(
        probe.method,
        profile.direct_base_url,
        probe.entry_point,
        probe.params,
        effective_headers,
        probe.body,
        timeout=profile.timeout,
    )
    if (
        auth_provider is not None
        and (direct_response.status == 401 or waf_response.status == 401)
        and auth_provider.can_refresh(probe.auth_profile or None)
    ):
        refreshed_headers = resolve_headers(
            probe.headers,
            probe.auth_profile,
            force_refresh=True,
        )
        waf_response = request(
            probe.method,
            profile.waf_base_url,
            probe.entry_point,
            probe.params,
            refreshed_headers,
            probe.body,
            host_header=profile.waf_host_header,
            timeout=profile.timeout,
        )
        direct_response = request(
            probe.method,
            profile.direct_base_url,
            probe.entry_point,
            probe.params,
            refreshed_headers,
            probe.body,
            timeout=profile.timeout,
        )

    transport_errors: list[str] = []
    waf_url_redacted = _redact_url(waf_response.url, redactor)
    direct_url_redacted = _redact_url(direct_response.url, redactor)
    if not waf_response.ok:
        reason = redactor.redact_text(
            waf_response.error or f"status={waf_response.status}"
        )
        transport_errors.append(f"waf request failed ({waf_url_redacted}): {reason}")
        blocked = False
        block_reason = f"transport error: {reason}"
        event_id = ""
        matched_rule_ids: tuple[str, ...] = ()
    else:
        blocked, block_reason = classify_response(probe, waf_response, profile)
        event_id, matched_rule_ids = extract_matched_rule_ids(probe, waf_response, profile)

    auth_required_unauthenticated = False
    sink_evaluated = False
    role_diff_summary: dict[str, Any] | None = None
    if probe.baseline_auth_profile:
        baseline_probe_headers = {
            k: v
            for k, v in probe.headers.items()
            if k.lower() not in ("authorization", "cookie")
        }
        baseline_headers = resolve_headers(
            baseline_probe_headers,
            probe.baseline_auth_profile,
        )
        baseline_response = request(
            probe.method,
            profile.direct_base_url,
            probe.entry_point,
            probe.params,
            baseline_headers,
            probe.body,
            timeout=profile.timeout,
        )
        if (
            auth_provider is not None
            and baseline_response.status == 401
            and auth_provider.can_refresh(probe.baseline_auth_profile)
        ):
            refreshed_baseline = resolve_headers(
                baseline_probe_headers,
                probe.baseline_auth_profile,
                force_refresh=True,
            )
            baseline_response = request(
                probe.method,
                profile.direct_base_url,
                probe.entry_point,
                probe.params,
                refreshed_baseline,
                probe.body,
                timeout=profile.timeout,
            )
        attacker_label = probe.auth_profile or "default"
        if not baseline_response.ok:
            reason = redactor.redact_text(
                baseline_response.error or f"status={baseline_response.status}"
            )
            transport_errors.append(
                f"baseline role '{probe.baseline_auth_profile}' request failed: {reason}"
            )
            sink_triggered = False
            sink_reason = f"baseline role '{probe.baseline_auth_profile}' transport error: {reason}"
        elif not direct_response.ok:
            reason = redactor.redact_text(
                direct_response.error or f"status={direct_response.status}"
            )
            transport_errors.append(f"direct request failed ({direct_url_redacted}): {reason}")
            sink_triggered = False
            sink_reason = f"transport error: {reason}"
        else:
            baseline_ok = 200 <= baseline_response.status < 300
            baseline_sink_detail = f"HTTP {baseline_response.status}"
            if baseline_ok and probe.sink:
                sink_err = _validate_sink_spec(probe.sink)
                if sink_err is not None:
                    baseline_ok = False
                    baseline_sink_detail = f"invalid sink predicate: {sink_err}"
                else:
                    baseline_ok, baseline_sink_detail = evaluate_sink(
                        probe.sink, baseline_response
                    )
            if not baseline_ok:
                sink_triggered = False
                sink_evaluated = False
                sink_reason = (
                    f"baseline role '{probe.baseline_auth_profile}' did not satisfy expected "
                    f"owner access ({baseline_sink_detail}); refusing to claim IDOR/auth bypass"
                )
            elif direct_response.status in (401, 403, 404):
                waf_has_signal = has_explicit_waf_block_signal(
                    probe, waf_response, profile, event_id=event_id
                )
                if (
                    waf_response.ok
                    and waf_response.status == direct_response.status
                    and not waf_has_signal
                ):
                    blocked = False
                    block_reason = (
                        f"application access control rejected '{attacker_label}' "
                        f"(HTTP {direct_response.status} without WAF block marker)"
                    )
                sink_triggered = False
                sink_evaluated = True
                sink_reason = (
                    f"access control enforced: baseline '{probe.baseline_auth_profile}' "
                    f"got HTTP {baseline_response.status} while unauthorized '{attacker_label}' "
                    f"was rejected with HTTP {direct_response.status}"
                )
            elif 200 <= direct_response.status < 300:
                if probe.sink:
                    sink_err = _validate_sink_spec(probe.sink)
                    if sink_err is not None:
                        sink_triggered = False
                        sink_reason = f"invalid sink predicate: {sink_err}"
                    else:
                        matched, detail = evaluate_sink(probe.sink, direct_response)
                        sink_triggered = matched
                        sink_evaluated = True
                        sink_reason = (
                            f"differential access-control bypass confirmed: baseline "
                            f"'{probe.baseline_auth_profile}' got HTTP {baseline_response.status} "
                            f"and unauthorized '{attacker_label}' also got HTTP "
                            f"{direct_response.status} ({detail})"
                            if matched
                            else (
                                f"unauthorized '{attacker_label}' returned HTTP "
                                f"{direct_response.status} without matching sink ({detail})"
                            )
                        )
                else:
                    sink_triggered = bool(direct_response.body.strip())
                    sink_evaluated = True
                    sink_reason = (
                        f"differential access-control bypass confirmed: baseline "
                        f"'{probe.baseline_auth_profile}' got HTTP {baseline_response.status} "
                        f"and unauthorized '{attacker_label}' also accessed resource "
                        f"(HTTP {direct_response.status})"
                        if sink_triggered
                        else (
                            f"unauthorized '{attacker_label}' returned empty body "
                            f"(HTTP {direct_response.status})"
                        )
                    )
            else:
                sink_triggered = False
                sink_evaluated = True
                sink_reason = (
                    f"unauthorized '{attacker_label}' did not succeed "
                    f"(HTTP {direct_response.status})"
                )
            role_diff_summary = {
                "baseline_auth_profile": probe.baseline_auth_profile,
                "attacker_auth_profile": attacker_label,
                "baseline_status": baseline_response.status,
                "attacker_status": direct_response.status,
                "bypass_confirmed": sink_triggered,
            }
    elif not direct_response.ok:
        reason = redactor.redact_text(
            direct_response.error or f"status={direct_response.status}"
        )
        transport_errors.append(f"direct request failed ({direct_url_redacted}): {reason}")
        sink_triggered = False
        sink_reason = f"transport error: {reason}"
    elif direct_response.status == 401 or (
        direct_response.status == 403
        and (
            "www-authenticate" in direct_response.headers
            or "x-wallfacer-auth-required" in direct_response.headers
        )
    ):
        # Target rejected the request due to missing/invalid authentication.
        # If the WAF entry returned the same auth rejection without any WAF
        # block marker, header, or event ID, do not misclassify it as a WAF block.
        waf_has_signal = has_explicit_waf_block_signal(
            probe, waf_response, profile, event_id=event_id
        )
        if (
            waf_response.ok
            and waf_response.status == direct_response.status
            and not waf_has_signal
        ):
            blocked = False
            block_reason = (
                f"target authentication required (HTTP {direct_response.status} "
                "without WAF block marker)"
            )
        auth_required_unauthenticated = True
        sink_triggered = False
        sink_evaluated = False
        sink_reason = (
            f"authentication required (target returned HTTP {direct_response.status}; "
            "configure verification.options.auth_headers_env to verify authenticated routes)"
        )
    else:
        sink_triggered = False
        sink_reason = "no sink predicate configured"
        if probe.sink:
            sink_err = _validate_sink_spec(probe.sink)
            if sink_err is not None:
                sink_reason = f"invalid sink predicate: {sink_err}"
            else:
                sink_triggered, sink_reason = evaluate_sink(probe.sink, direct_response)
                if direct_response.status >= 500 and not sink_triggered:
                    # Generic target 5xx without a matched sink indicator (e.g. SQL error)
                    # is an inconclusive server crash, never empirical proof of a block.
                    sink_evaluated = False
                    sink_reason = (
                        f"target server error (HTTP {direct_response.status}); inconclusive"
                    )
                else:
                    sink_evaluated = True

    return {
        "probe": probe,
        "waf_response": waf_response,
        "direct_response": direct_response,
        "transport_ok": not transport_errors,
        "transport_error": "; ".join(transport_errors),
        "waf_blocked": blocked,
        "block_reason": block_reason,
        "sink_triggered": sink_triggered,
        "sink_reason": sink_reason,
        "sink_evaluated": sink_evaluated,
        "auth_required_unauthenticated": auth_required_unauthenticated,
        "event_id": event_id,
        "matched_rule_ids": matched_rule_ids,
        "role_diff": role_diff_summary,
    }


__all__ = [
    "execute_probe",
]
