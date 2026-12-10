"""Live HTTP verification sandbox driving a real target behind a real WAF.

``LocalRuleSandbox`` replays a *simulated* WAF and target pair. This module
implements the same :class:`~wallfacer.sandbox.VerificationSandbox` contract
against the local lab: a KVM target host running the real application, fronted
by a real WAF (SafeLine CE).

Every probe is executed twice:

``waf``
    the request goes through the WAF entry point, so the verdict reflects the
    deployed control;
``direct``
    the same request goes straight to the target, which proves whether the
    vulnerable sink actually fires.

The difference between both answers is the evidence the deduction engine
needs: a blocked request plus a firing sink means the control works, a
pass-through request plus a firing sink means the chain is really open.

The sandbox never mutates the target: remediation is applied out of band by the
operator and ``verify_closure`` only re-runs the probe to observe the effect.
"""

from __future__ import annotations

import json
import re
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Protocol

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    ControlGate,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
)
from wallfacer.sandbox.edr_observer import (
    apply_edr_observation_to_gate,
    observe_edr_window,
    resolve_edr_target,
    resolve_workload_edr_agent,
)
from wallfacer.sandbox.payload import canonical_payload_match
from wallfacer.sandbox.probe_profile import (
    BODY_SNIPPET_LIMIT,
    DEFAULT_MAX_SYNTHESIZED_PROBES,
    BenignControlSpec,
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
    UnsafeTargetURLError,
    _NoRedirectHandler,
    _parse_remediation_override,
    _redact_url,
    _SecretRedactor,
    _validate_entry_path,
    _validate_headers,
    _validate_sink_spec,
    evaluate_sink,
    load_probe_profile,
    validate_target_url,
)
from wallfacer.sandbox.probe_synthesis import (
    SAFE_SYNTHESIS_METHODS,
    SYNTHESIS_CANARY_TOKEN,
    ProbeSynthesisResult,
    _apply_payload_encoding,
    _check_overrides_destructive,
    _check_probe_destructive,
    _has_header_ci,
    _merge_cookie_header,
    is_destructive_payload,
    synthesize_live_probe,
)
from wallfacer.sandbox.receipt import HttpReceiptStore, build_http_receipt
from wallfacer.sandbox.waf_criteria import (
    DEFAULT_BLOCKED_STATUS,
    DEFAULT_EVENT_PATTERN,
    WAF_BACKEND_PRESETS,
    WafBackendCriteria,
    normalize_matched_rule_ids,
    resolve_waf_criteria,
)

if TYPE_CHECKING:
    from wallfacer.sandbox.auth_session import AuthSessionProvider
    from wallfacer.sandbox.edr_plane import EdrAlertObservation, EdrObserver


class _ContextCompilerProtocol(Protocol):
    """Minimal structural protocol for compiling chain verification contexts."""

    def compile(
        self,
        store: GraphStore,
        chain: AttackChain,
        project_id: str | None = None,
    ) -> VerificationContext: ...


class LiveHttpSandbox:
    """Verification sandbox that replays probes against the live lab target."""

    SANDBOX_TIER: SandboxTier = SandboxTier.LAB
    SANDBOX_BACKEND: str = "live"
    SUPPORTED_STAGES: frozenset[KillChainStage] = frozenset(
        {KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS}
    )

    def __init__(
        self,
        store: GraphStore,
        project_id: str = "default",
        profile: LiveProbeProfile | None = None,
        *,
        allow_remote: bool = False,
        allow_synthesis: bool | None = None,
        max_synthesized_probes: int | None = None,
        context_compiler: _ContextCompilerProtocol | None = None,
        edr_observer: EdrObserver | None = None,
        auth_headers: dict[str, str] | None = None,
        auth_provider: AuthSessionProvider | None = None,
        verify_tls: bool = True,
        secret_values: Sequence[str] | None = None,
        receipt_store: HttpReceiptStore | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._allow_remote = allow_remote
        if profile is not None:
            validate_target_url(
                profile.waf_base_url,
                allow_remote=allow_remote,
                label="waf.base_url",
            )
            validate_target_url(
                profile.direct_base_url,
                allow_remote=allow_remote,
                label="direct.base_url",
            )
        self._profile = profile
        self._allow_synthesis = (
            bool(allow_synthesis)
            if allow_synthesis is not None
            else (profile.allow_synthesis if profile is not None else False)
        )
        self._max_synthesized_probes = (
            max(0, int(max_synthesized_probes))
            if max_synthesized_probes is not None
            else (
                max(0, int(profile.max_synthesized_probes))
                if profile is not None
                else DEFAULT_MAX_SYNTHESIZED_PROBES
            )
        )
        self._context_compiler = context_compiler
        self._edr_observer = edr_observer
        self._receipt_store = receipt_store
        self._recorded_probes: dict[str, LiveProbe] = {}
        self._recorded_probes_lock = threading.Lock()
        self._auth_headers: dict[str, str] = {
            str(k).strip(): str(v) for k, v in (auth_headers or {}).items() if str(k).strip()
        }
        self._auth_provider = auth_provider
        self._verify_tls = bool(verify_tls)
        self._lock = threading.RLock()
        self._synthesized_probes_executed = 0
        provider_secrets = auth_provider.secret_values() if auth_provider is not None else ()
        effective_secrets = tuple(
            dict.fromkeys(
                (
                    *(secret_values or (profile.secret_values if profile is not None else ())),
                    *provider_secrets,
                )
            )
        )
        self._redactor = _SecretRedactor(effective_secrets)

    @property
    def supported_stages(self) -> frozenset[KillChainStage]:
        """Return Kill Chain stages deterministically evaluable by this sandbox."""
        if self._edr_observer is not None:
            return self.SUPPORTED_STAGES | {KillChainStage.EDR_EVASION}
        return self.SUPPORTED_STAGES

    def _resolve_workload_edr_agent(self, chain: AttackChain) -> tuple[str, str] | None:
        """Resolve the EDR agent that monitors the workload hosting the chain sink."""
        return resolve_workload_edr_agent(self._store, chain)

    def _resolve_edr_target(self, chain: AttackChain) -> tuple[str, str]:
        """Resolve ``(agent_id, host)`` for the runtime EDR observation."""
        return resolve_edr_target(self._store, chain)

    def observe_edr(
        self,
        chain: AttackChain,
        window_start: datetime | str,
        window_end: datetime | str,
        *,
        sink_triggered: bool = False,
    ) -> tuple[Evidence | None, EdrAlertObservation | None]:
        """Query the attached ``EdrObserver`` for alerts inside the replay window."""
        if self._edr_observer is None:
            return None, None
        return observe_edr_window(
            self._edr_observer,
            self._store,
            chain,
            window_start,
            window_end,
            redact_text=self._redactor.redact_text,
            sink_triggered=sink_triggered,
        )

    def _apply_edr_observation(
        self,
        chain: AttackChain,
        edr_gate: ControlGate,
        window_start: datetime,
        window_end: datetime,
        *,
        sink_triggered: bool,
    ) -> EdrAlertObservation | None:
        ev, obs = self.observe_edr(
            chain,
            window_start,
            window_end,
            sink_triggered=sink_triggered,
        )
        return apply_edr_observation_to_gate(
            edr_gate,
            ev,
            obs,
            sink_triggered=sink_triggered,
        )

    @property
    def profile(self) -> LiveProbeProfile | None:
        """Return the configured live probe profile."""
        return self._profile

    @property
    def allow_remote(self) -> bool:
        """Return whether non-local/non-RFC1918 probe targets are permitted."""
        return self._allow_remote

    @property
    def allow_synthesis(self) -> bool:
        """Return whether unmatched chains may synthesize controlled probes."""
        return self._allow_synthesis

    @property
    def max_synthesized_probes(self) -> int:
        """Return the maximum number of synthesized probes permitted for this sandbox."""
        return self._max_synthesized_probes

    @property
    def synthesized_probes_executed(self) -> int:
        """Return how many synthesized probes have been dispatched by this sandbox."""
        with self._lock:
            return self._synthesized_probes_executed

    def _compile_context(self, chain: AttackChain) -> VerificationContext:
        if self._context_compiler is not None:
            return self._context_compiler.compile(self._store, chain, self._project_id)
        from wallfacer.deduction.context_compiler import VerificationContextCompiler

        return VerificationContextCompiler().compile(self._store, chain, self._project_id)

    def _summarize_payload_tested(
        self,
        effective: LiveProbe,
        details: dict[str, Any],
    ) -> dict[str, Any] | str:
        """Return redacted payload summary across query and non-query carriers."""
        if effective.params:
            return self._redactor.redact_mapping(effective.params)
        injected = details.get("injected_payload")
        if injected:
            return self._redactor.redact_text(str(injected))
        if effective.body:
            return self._redactor.redact_text(effective.body)
        return ""

    def _resolve_static_probe_overrides(
        self,
        static_probe: LiveProbe,
        hypothesis: ExploitHypothesis | None,
        overrides: dict[str, Any],
        destructive_reason: str | None,
    ) -> tuple[LiveProbe | None, bool, str, dict[str, Any]]:
        """Validate and apply task overrides onto a statically matched probe."""
        if destructive_reason is not None:
            return (
                None,
                False,
                "destructive_payload_rejected",
                {"detail": destructive_reason, "probe_id": static_probe.probe_id},
            )
        payload = str(overrides["payload"]) if "payload" in overrides else None
        encoding = str(overrides.get("encoding") or "").strip().lower()
        entry_point: str | None = None
        if "entry_point" in overrides and overrides["entry_point"] is not None:
            entry_point = str(overrides["entry_point"]).strip()
            entry_err = _validate_entry_path(entry_point)
            if entry_err is not None:
                return (
                    None,
                    False,
                    "invalid_entry_point",
                    {
                        "entry_point": entry_point,
                        "detail": entry_err,
                        "probe_id": static_probe.probe_id,
                    },
                )
        elif static_probe.is_wildcard and hypothesis is not None:
            hyp_entry = hypothesis.entry_point.strip()
            if hyp_entry:
                entry_err = _validate_entry_path(hyp_entry)
                if entry_err is not None:
                    return (
                        None,
                        False,
                        "invalid_entry_point",
                        {
                            "entry_point": hyp_entry,
                            "detail": entry_err,
                            "probe_id": static_probe.probe_id,
                        },
                    )
                entry_point = hyp_entry
        raw_headers = overrides.get("headers")
        headers = (
            {str(k): str(v) for k, v in raw_headers.items()}
            if isinstance(raw_headers, dict)
            else {}
        )
        if overrides.get("cookies"):
            merged_cookie = _merge_cookie_header(
                headers.get("Cookie", static_probe.headers.get("Cookie", "")),
                overrides.get("cookies"),
            )
            if merged_cookie:
                headers["Cookie"] = merged_cookie
        bad_header = _validate_headers(headers)
        if bad_header is not None:
            return (
                None,
                False,
                "invalid_header_value",
                {"header": bad_header, "probe_id": static_probe.probe_id},
            )
        raw_params = overrides.get("params")
        params = (
            {str(k): str(v) for k, v in raw_params.items()}
            if isinstance(raw_params, dict)
            else None
        )
        method = (
            str(overrides.get("method") or overrides.get("http_method") or "").strip().upper()
            or None
        )
        if method is not None and method not in SAFE_SYNTHESIS_METHODS:
            return (
                None,
                False,
                "unsafe_method_for_synthesis",
                {"method": method, "probe_id": static_probe.probe_id},
            )
        raw_body = overrides.get("body")
        raw_json = overrides.get("json")
        body: str | None = None
        if isinstance(raw_json, dict):
            body = json.dumps(raw_json)
            if not _has_header_ci(headers, "Content-Type") and not _has_header_ci(
                static_probe.headers, "Content-Type"
            ):
                headers["Content-Type"] = "application/json"
        elif isinstance(raw_body, dict):
            body = json.dumps(raw_body)
            if not _has_header_ci(headers, "Content-Type") and not _has_header_ci(
                static_probe.headers, "Content-Type"
            ):
                headers["Content-Type"] = "application/json"
        elif raw_body is not None:
            body = str(raw_body)

        if payload is None and encoding:
            base_params = params if params is not None else static_probe.params
            if "q" in base_params:
                payload = base_params["q"]
            elif len(base_params) == 1:
                payload = next(iter(base_params.values()))
            elif body is not None:
                body = _apply_payload_encoding(body, encoding, transport_url_encodes=True)
            elif static_probe.body is not None:
                body = _apply_payload_encoding(
                    static_probe.body, encoding, transport_url_encodes=True
                )
        if payload is not None and encoding:
            payload = _apply_payload_encoding(payload, encoding, transport_url_encodes=True)
        sink: dict[str, Any] | None = None
        if "sink" in overrides and overrides["sink"] is not None:
            if static_probe.sink:
                return (
                    None,
                    False,
                    "static_sink_override_rejected",
                    {"probe_id": static_probe.probe_id},
                )
            raw_sink = overrides["sink"]
            if not isinstance(raw_sink, dict) or _validate_sink_spec(raw_sink) is not None:
                return (
                    None,
                    False,
                    "invalid_sink_predicate",
                    {"probe_id": static_probe.probe_id, "sink": raw_sink},
                )
            sink = dict(raw_sink)
        effective = static_probe.with_overrides(
            payload=payload,
            entry_point=entry_point,
            headers=headers,
            method=method,
            params=params,
            body=body,
            sink=sink,
        )
        post_destructive = _check_probe_destructive(effective)
        if post_destructive is not None:
            return (
                None,
                False,
                "destructive_payload_rejected",
                {"detail": post_destructive, "probe_id": effective.probe_id},
            )
        return effective, False, "", {"selected_wildcard": static_probe.is_wildcard}

    def _resolve_synthesized_probe(
        self,
        chain: AttackChain,
        profile: LiveProbeProfile,
        hypothesis: ExploitHypothesis | None,
        overrides: dict[str, Any],
    ) -> tuple[LiveProbe | None, bool, str, dict[str, Any]]:
        """Synthesize a controlled probe within the configured synthesis budget."""
        with self._lock:
            if self._synthesized_probes_executed >= self._max_synthesized_probes:
                return (
                    None,
                    True,
                    "synthesis_budget_exhausted",
                    {
                        "synthesized_probes_executed": self._synthesized_probes_executed,
                        "max_synthesized_probes": self._max_synthesized_probes,
                    },
                )

        context = self._compile_context(chain)
        synth = synthesize_live_probe(
            context=context,
            profile=profile,
            hypothesis=hypothesis,
            overrides=overrides,
        )
        if synth.probe is None:
            return None, True, synth.reason or "synthesis_failed", dict(synth.details)

        post_destructive = _check_probe_destructive(synth.probe)
        if post_destructive is not None:
            return (
                None,
                True,
                "destructive_payload_rejected",
                {"detail": post_destructive, "probe_id": synth.probe.probe_id},
            )

        with self._lock:
            if self._synthesized_probes_executed >= self._max_synthesized_probes:
                return (
                    None,
                    True,
                    "synthesis_budget_exhausted",
                    {
                        "synthesized_probes_executed": self._synthesized_probes_executed,
                        "max_synthesized_probes": self._max_synthesized_probes,
                    },
                )
            self._synthesized_probes_executed += 1

        return synth.probe, True, "", dict(synth.details)

    def _resolve_probe(
        self,
        chain: AttackChain,
        hypothesis: ExploitHypothesis | None,
        overrides: dict[str, Any],
    ) -> tuple[LiveProbe | None, bool, str, dict[str, Any]]:
        profile = self._profile
        if profile is None:
            return None, False, "missing_probe_profile", {}

        destructive_reason = _check_overrides_destructive(overrides)
        static_probe = profile.select(hypothesis)
        if static_probe is not None:
            return self._resolve_static_probe_overrides(
                static_probe, hypothesis, overrides, destructive_reason
            )
        if not self._allow_synthesis:
            return None, False, "no_probe_match", {}
        return self._resolve_synthesized_probe(chain, profile, hypothesis, overrides)

    # -- HTTP plumbing ---------------------------------------------------------
    def _request(
        self,
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        host_header: str = "",
        timeout: int = 15,
    ) -> ProbeResponse:
        validated_base = validate_target_url(
            base_url,
            allow_remote=self._allow_remote,
            label="base_url",
        )
        raw_entry = entry_point.strip()
        if raw_entry.startswith(("//", "@")) or "://" in raw_entry.split("?", 1)[0]:
            raise UnsafeTargetURLError(
                f"Unsafe entry_point {entry_point!r}: must not override scheme or authority"
            )
        normalized_entry = (
            raw_entry if (not raw_entry or raw_entry.startswith("/")) else f"/{raw_entry}"
        )
        url = f"{validated_base.rstrip('/')}{normalized_entry}"
        if params:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(params)}"
        validate_target_url(url, allow_remote=self._allow_remote, label="request_url")
        if urllib.parse.urlsplit(url).netloc != urllib.parse.urlsplit(validated_base).netloc:
            raise UnsafeTargetURLError(
                f"Resolved request URL {url!r} escaped base authority {validated_base!r}"
            )

        data = body.encode("utf-8") if body else None
        request = urllib.request.Request(url, data=data, method=method)  # noqa: S310
        request.add_header("Accept", "application/json, text/html;q=0.9")
        request.add_header("User-Agent", "wallfacer-live-sandbox/1.0")
        for key, value in headers.items():
            request.add_header(key, value)
        if host_header:
            request.add_header("Host", host_header)
        try:
            handlers: list[urllib.request.BaseHandler] = [
                urllib.request.ProxyHandler({}),
                _NoRedirectHandler(),
            ]
            if not self._verify_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
            opener = urllib.request.build_opener(*handlers)
            with opener.open(request, timeout=timeout) as response:  # noqa: S310
                payload = response.read().decode("utf-8", "replace")
                return ProbeResponse(
                    url=url,
                    status=int(response.status),
                    body=payload,
                    headers={k.lower(): v for k, v in response.headers.items()},
                )
        except UnsafeTargetURLError:
            raise
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8", "replace")
            return ProbeResponse(
                url=url,
                status=int(exc.code),
                body=payload,
                headers={k.lower(): v for k, v in (exc.headers or {}).items()},
            )
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return ProbeResponse(url=url, status=0, body="", error=str(exc))

    def _effective_waf_criteria(self, probe: LiveProbe) -> WafBackendCriteria | None:
        """Return profile-level ``WafBackendCriteria`` if configured."""
        return self._profile.waf_criteria if self._profile is not None else None

    def _classify(self, probe: LiveProbe, response: ProbeResponse) -> tuple[bool, str]:
        """Return whether a response was blocked by the WAF."""
        criteria = self._effective_waf_criteria(probe)
        blocked_status = probe.blocked_status
        block_markers = probe.block_markers
        block_headers: dict[str, str] = {}
        require_marker_or_header = False
        if criteria is not None:
            if not block_markers and criteria.block_markers:
                block_markers = criteria.block_markers
            block_headers = criteria.block_headers
            require_marker_or_header = criteria.require_marker_or_header

        matched_header = ""
        for hdr_name, expected_val in block_headers.items():
            actual_val = response.headers.get(hdr_name.lower())
            if actual_val is None:
                continue
            if not expected_val or expected_val.lower() in actual_val.lower():
                matched_header = f"{hdr_name}={actual_val}" if expected_val else hdr_name
                break

        matched_marker = ""
        lowered = response.body.lower()
        for marker in block_markers:
            if marker.lower() in lowered:
                matched_marker = marker
                break

        status_matched = response.status in blocked_status
        if require_marker_or_header:
            if status_matched and (matched_header or matched_marker):
                detail = matched_header or f"marker {matched_marker!r}"
                return True, f"http status {response.status} with WAF {detail}"
            if matched_header:
                return True, f"response header matches WAF block header {matched_header!r}"
            if matched_marker:
                return True, f"body contains WAF block marker {matched_marker!r}"
            return False, (
                f"http status {response.status} without required WAF block marker/header"
            )

        if matched_header:
            return True, f"response header matches WAF block header {matched_header!r}"
        if status_matched:
            return True, f"http status {response.status} is a WAF block status"
        if matched_marker:
            return True, f"body contains WAF block marker {matched_marker!r}"
        return False, f"http status {response.status} without WAF block marker"

    @staticmethod
    def _event_id(probe: LiveProbe, response: ProbeResponse) -> str:
        match = re.search(probe.event_id_pattern, response.body)
        return match.group(1) if match else ""

    def _extract_matched_rule_ids(
        self,
        probe: LiveProbe,
        response: ProbeResponse,
    ) -> tuple[str, tuple[str, ...]]:
        """Extract and normalize WAF rule/event identifiers across backends (S2-5)."""
        criteria = self._effective_waf_criteria(probe)
        raw_ids: list[str] = []
        event_id = self._event_id(probe, response)
        if event_id:
            raw_ids.append(event_id)

        if criteria is not None:
            for hdr_name in criteria.rule_id_headers:
                hdr_val = response.headers.get(hdr_name.lower())
                if hdr_val:
                    raw_ids.append(hdr_val)
            for pattern in criteria.rule_id_patterns:
                try:
                    for match in re.finditer(pattern, response.body):
                        group_val = match.group(1) if match.lastindex else match.group(0)
                        if group_val:
                            raw_ids.append(group_val)
                except re.error:
                    continue
            prefix = criteria.rule_id_prefix or criteria.backend or "event"
            normalized = normalize_matched_rule_ids(raw_ids, prefix=prefix)
            if not event_id and raw_ids:
                first_token = re.split(r"[,;\s]+", raw_ids[0].strip())[0].strip()
                event_id = first_token
            return event_id, normalized

        normalized = (f"event:{event_id}",) if event_id else ()
        return event_id, normalized

    def _resolve_request_headers(
        self,
        probe_headers: dict[str, str],
        auth_profile: str = "",
        *,
        force_refresh: bool = False,
    ) -> dict[str, str]:
        """Merge static auth headers, dynamic session headers, and probe headers."""
        if self._auth_provider is not None:
            session_headers = self._auth_provider.get_headers(
                auth_profile or None,
                force_refresh=force_refresh,
            )
            self._redactor.add_secrets(self._auth_provider.secret_values())
            if auth_profile.strip().lower() in {"anonymous", "none", "unauthenticated"}:
                return dict(probe_headers)
            return {**self._auth_headers, **session_headers, **probe_headers}
        return {**self._auth_headers, **probe_headers}

    # -- probe execution -------------------------------------------------------
    def _execute(self, probe: LiveProbe) -> dict[str, Any]:
        """Run one probe against the WAF entry and the direct target."""
        profile = self._profile
        if profile is None:
            raise RuntimeError("LiveHttpSandbox requires a probe profile")

        effective_headers = self._resolve_request_headers(probe.headers, probe.auth_profile)
        waf_response = self._request(
            probe.method,
            profile.waf_base_url,
            probe.entry_point,
            probe.params,
            effective_headers,
            probe.body,
            host_header=profile.waf_host_header,
            timeout=profile.timeout,
        )
        direct_response = self._request(
            probe.method,
            profile.direct_base_url,
            probe.entry_point,
            probe.params,
            effective_headers,
            probe.body,
            timeout=profile.timeout,
        )
        if (
            self._auth_provider is not None
            and (direct_response.status == 401 or waf_response.status == 401)
            and self._auth_provider.can_refresh(probe.auth_profile or None)
        ):
            refreshed_headers = self._resolve_request_headers(
                probe.headers,
                probe.auth_profile,
                force_refresh=True,
            )
            waf_response = self._request(
                probe.method,
                profile.waf_base_url,
                probe.entry_point,
                probe.params,
                refreshed_headers,
                probe.body,
                host_header=profile.waf_host_header,
                timeout=profile.timeout,
            )
            direct_response = self._request(
                probe.method,
                profile.direct_base_url,
                probe.entry_point,
                probe.params,
                refreshed_headers,
                probe.body,
                timeout=profile.timeout,
            )

        transport_errors: list[str] = []
        waf_url_redacted = _redact_url(waf_response.url, self._redactor)
        direct_url_redacted = _redact_url(direct_response.url, self._redactor)
        if not waf_response.ok:
            reason = self._redactor.redact_text(
                waf_response.error or f"status={waf_response.status}"
            )
            transport_errors.append(f"waf request failed ({waf_url_redacted}): {reason}")
            blocked = False
            block_reason = f"transport error: {reason}"
            event_id = ""
            matched_rule_ids: tuple[str, ...] = ()
        else:
            blocked, block_reason = self._classify(probe, waf_response)
            event_id, matched_rule_ids = self._extract_matched_rule_ids(probe, waf_response)

        auth_required_unauthenticated = False
        sink_evaluated = False
        role_diff_summary: dict[str, Any] | None = None
        if probe.baseline_auth_profile:
            baseline_headers = self._resolve_request_headers(
                probe.headers,
                probe.baseline_auth_profile,
            )
            baseline_response = self._request(
                probe.method,
                profile.direct_base_url,
                probe.entry_point,
                probe.params,
                baseline_headers,
                probe.body,
                timeout=profile.timeout,
            )
            if (
                self._auth_provider is not None
                and baseline_response.status == 401
                and self._auth_provider.can_refresh(probe.baseline_auth_profile)
            ):
                refreshed_baseline = self._resolve_request_headers(
                    probe.headers,
                    probe.baseline_auth_profile,
                    force_refresh=True,
                )
                baseline_response = self._request(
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
                reason = self._redactor.redact_text(
                    baseline_response.error or f"status={baseline_response.status}"
                )
                transport_errors.append(
                    f"baseline role '{probe.baseline_auth_profile}' request failed: {reason}"
                )
                sink_triggered = False
                sink_reason = f"baseline role '{probe.baseline_auth_profile}' transport error: {reason}"
            elif not direct_response.ok:
                reason = self._redactor.redact_text(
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
                    waf_has_marker = any(
                        marker.lower() in waf_response.body.lower()
                        for marker in probe.block_markers
                    )
                    if (
                        waf_response.ok
                        and waf_response.status == direct_response.status
                        and not waf_has_marker
                        and not event_id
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
            reason = self._redactor.redact_text(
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
            # block marker or event ID, do not misclassify it as a WAF block.
            waf_has_marker = any(
                marker.lower() in waf_response.body.lower() for marker in probe.block_markers
            )
            if (
                waf_response.ok
                and waf_response.status == direct_response.status
                and not waf_has_marker
                and not event_id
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

    def _evidences(self, result: dict[str, Any]) -> tuple[Evidence, ...]:
        """Build the evidence tuple of a probe execution."""
        probe: LiveProbe = result["probe"]
        waf_response: ProbeResponse = result["waf_response"]
        direct_response: ProbeResponse = result["direct_response"]
        redactor = self._redactor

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

    # -- VerificationSandbox contract ------------------------------------------
    def _record_receipts(
        self,
        probe: LiveProbe,
        result: dict[str, Any],
        *,
        chain_id: str,
        gate_id: str = "gate-p3-waf",
    ) -> tuple[str | None, str | None]:
        if self._receipt_store is None:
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
                redactor=self._redactor,
            )
            waf_ref = self._receipt_store.save(waf_receipt)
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
                redactor=self._redactor,
            )
            direct_ref = self._receipt_store.save(direct_receipt)
        return waf_ref, direct_ref

    def receipt_resolver(self) -> Callable[[str], str | None] | None:
        """Return the receipt corpus resolver when receipts are recorded.

        The verdict evidence guard uses it to prove that every quoted evidence
        really comes from the recorded HTTP receipt. It is public so the
        collaboration blackboard can verify receipt-backed gate evidence too.
        """
        if self._receipt_store is None:
            return None
        return self._receipt_store.resolve_corpus

    @staticmethod
    def _attach_receipt_refs(
        evidences: list[Evidence],
        waf_ref: str | None,
        direct_ref: str | None,
    ) -> list[Evidence]:
        if waf_ref is None and direct_ref is None:
            return evidences
        updated: list[Evidence] = []
        for ev in evidences:
            ref = ev.raw_ref
            if ref is None:
                if ev.source.endswith(":waf") and waf_ref is not None:
                    ref = waf_ref
                elif ev.source.endswith(":direct") and direct_ref is not None:
                    ref = direct_ref
            if ref != ev.raw_ref:
                updated.append(
                    Evidence(
                        source=ev.source,
                        location=ev.location,
                        summary=ev.summary,
                        raw_ref=ref,
                    )
                )
            else:
                updated.append(ev)
        return updated

    def replay_chain(
        self,
        chain: AttackChain,
        *,
        prefer_recorded: bool = False,
    ) -> SandboxReplayResult:
        """Replay the chain hypothesis against the live WAF and target."""
        hypothesis = chain.exploit_hypothesis
        recorded_probe: LiveProbe | None = None
        if prefer_recorded:
            with self._recorded_probes_lock:
                recorded_probe = self._recorded_probes.get(chain.chain_id)
        if recorded_probe is not None:
            executed_probe: LiveProbe | None = recorded_probe
            synthesized = False
            fail_reason = ""
            details: dict[str, Any] = {"replayed_recorded_probe": True}
        else:
            executed_probe, synthesized, fail_reason, details = self._resolve_probe(
                chain, hypothesis, {}
            )
        if executed_probe is None:
            if fail_reason in ("no_probe_match", "missing_probe_profile"):
                ev = Evidence(
                    source="live-target-probe",
                    location="probe-profile",
                    summary=(
                        "No live probe is configured for this chain; the WAF control "
                        "stays unverified"
                    ),
                )
            else:
                ev = Evidence(
                    source="live-target-probe",
                    location="probe-synthesis",
                    summary=(
                        f"No live probe executed ({fail_reason}): synthesis did not "
                        "produce a replayable probe"
                    ),
                )
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=None,
                matched_rule_ids=(),
                evidences=(ev,),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )

        selected_wildcard = bool(details.get("selected_wildcard"))
        hypothesis_entry = str(hypothesis.entry_point if hypothesis else "").strip()
        result = self._execute(executed_probe)
        if result["transport_ok"]:
            with self._recorded_probes_lock:
                self._recorded_probes[chain.chain_id] = executed_probe
        waf_ref, direct_ref = self._record_receipts(
            executed_probe, result, chain_id=chain.chain_id
        )
        waf_response: ProbeResponse = result["waf_response"]
        matched: tuple[str, ...] = tuple(result.get("matched_rule_ids") or ())
        evidences = self._attach_receipt_refs(list(self._evidences(result)), waf_ref, direct_ref)
        if synthesized:
            evidences.append(
                Evidence(
                    source="live-target-probe:synthesized",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        f"Synthesized {executed_probe.method} probe '{executed_probe.probe_id}' "
                        f"({executed_probe.vuln_type}) via carrier={details.get('carrier', 'query')} "
                        f"param={details.get('param', 'payload')}"
                    ),
                )
            )
        elif selected_wildcard or (
            hypothesis_entry and hypothesis_entry != executed_probe.entry_point
        ):
            evidences.append(
                Evidence(
                    source="live-target-probe:selection",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        f"Probe '{executed_probe.probe_id}' ({executed_probe.vuln_type}) was selected "
                        f"for the hypothesis entry point '{hypothesis_entry}'"
                    ),
                )
            )
        if not result["transport_ok"]:
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=None,
                matched_rule_ids=(),
                evidences=tuple(evidences),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )
        if not result["waf_blocked"] and not result.get("sink_evaluated"):
            evidences.append(
                Evidence(
                    source="live-target-probe:sink",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        "WAF did not block and sink predicate was not evaluated "
                        f"({result['sink_reason']}); probe verdict is inconclusive"
                    ),
                )
            )
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=waf_response.status,
                matched_rule_ids=matched,
                evidences=tuple(evidences),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )
        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            waf_blocked=bool(result["waf_blocked"]),
            sink_triggered=bool(result["sink_triggered"]),
            http_status=waf_response.status,
            matched_rule_ids=matched,
            evidences=tuple(evidences),
            sandbox_tier=self.SANDBOX_TIER,
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        """Replay the live probe for ``gate`` and record the verdict.

        When an ``edr_observer`` is attached, ``EDR_EVASION`` gates can be
        evaluated directly via empirical alert-window observation, and P3 probe
        replays that trigger the sink also enrich ``gate-p1-edr``.
        """
        if gate.stage == KillChainStage.EDR_EVASION and self._edr_observer is not None:
            t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
            replay = self.replay_chain(chain) if self._profile is not None else None
            t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
            sink_triggered = bool(replay is not None and replay.probe_executed and replay.sink_triggered)
            obs = self._apply_edr_observation(
                chain,
                gate,
                t_start,
                t_end,
                sink_triggered=sink_triggered,
            )
            if obs is not None and not obs.query_error and (obs.alerts_found > 0 or sink_triggered):
                chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                chain.refresh_status()
            return gate

        t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
        replay = self.replay_chain(chain)
        t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
        if not replay.probe_executed:
            if (
                gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                and gate.verdict not in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
            ):
                gate.verification_level = VerificationLevel.STATIC_ANALYSIS
                gate.verdict = GateVerdict.UNKNOWN
            gate.evidences.extend(replay.evidences)
            enforce_verdict_evidence(gate, receipt_resolver=self.receipt_resolver())
            return gate
        gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        gate.verdict = (
            GateVerdict.BLOCKED
            if (replay.waf_blocked or not replay.sink_triggered)
            else GateVerdict.BYPASSED
        )
        gate.evidences.extend(replay.evidences)
        enforce_verdict_evidence(gate, receipt_resolver=self.receipt_resolver())
        if self._edr_observer is not None and replay.sink_triggered:
            for candidate_gate in chain.gates:
                if candidate_gate.stage == KillChainStage.EDR_EVASION:
                    self._apply_edr_observation(
                        chain,
                        candidate_gate,
                        t_start,
                        t_end,
                        sink_triggered=True,
                    )
                    break
        chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        chain.refresh_status()
        return gate

    def _build_inconclusive_observation(
        self,
        chain: AttackChain,
        task: VerificationTask,
        *,
        runtime_artifacts: dict[str, Any],
        error_message: str,
        evidence_summary: str,
        evidence_location: str | None = None,
        replay_result: SandboxReplayResult | None = None,
    ) -> ExecutionObservation:
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.INCONCLUSIVE,
            replay_result=replay_result,
            runtime_artifacts={
                **runtime_artifacts,
                "sandbox_tier": self.SANDBOX_TIER.value,
            },
            error_message=error_message,
            evidences=(
                Evidence(
                    source="live-target-probe",
                    location=evidence_location or f"task:{task.task_id}",
                    summary=evidence_summary,
                ),
            ),
            round_index=task.round_index,
            project_id=self._project_id,
        )

    def _replay_edr_evasion_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
    ) -> ExecutionObservation:
        t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
        replay = self.replay_chain(chain) if self._profile is not None else None
        t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
        sink_triggered = bool(replay is not None and replay.probe_executed and replay.sink_triggered)
        ev, obs = self.observe_edr(
            chain,
            t_start,
            t_end,
            sink_triggered=sink_triggered,
        )
        edr_evidences: tuple[Evidence, ...] = (
            (ev,)
            if ev is not None
            else (
                Evidence(
                    source="lab:live-edr-observer",
                    location=f"task:{task.task_id}",
                    summary="No EDR alerts and no triggered sink observed inside window",
                ),
            )
        )
        if obs is None or obs.query_error or (obs.alerts_found == 0 and not sink_triggered):
            outcome = ObservationOutcome.INCONCLUSIVE
        elif obs.alerts_found > 0 and obs.enforced:
            outcome = ObservationOutcome.BLOCKED
        else:
            outcome = ObservationOutcome.TRIGGERED
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=outcome,
            runtime_artifacts={
                "stage": task.stage.value,
                "gate_id": task.gate_id,
                "sandbox_tier": self.SANDBOX_TIER.value,
                "alerts_found": obs.alerts_found if obs is not None else 0,
                "edr_enforced": obs.enforced if obs is not None else False,
                "matched_rule_ids": list(obs.matched_rule_ids) if obs is not None else [],
                "sink_triggered": sink_triggered,
            },
            evidences=edr_evidences,
            round_index=task.round_index,
            project_id=self._project_id,
        )

    def _build_probe_failure_observation(
        self,
        chain: AttackChain,
        task: VerificationTask,
        fail_reason: str,
        details: dict[str, Any],
    ) -> ExecutionObservation:
        reason_code = fail_reason or "no_probe_match"
        fail_evidences = (
            Evidence(
                source="live-target-probe",
                location=f"task:{task.task_id}",
                summary=(
                    "No live probe matches the hypothesis"
                    if reason_code == "no_probe_match"
                    else f"Live probe resolution failed ({reason_code})"
                ),
            ),
        )
        fail_replay = (
            None
            if reason_code in ("no_probe_match", "missing_probe_profile")
            else SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                waf_blocked=False,
                sink_triggered=False,
                http_status=None,
                matched_rule_ids=(),
                evidences=fail_evidences,
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )
        )
        redacted_details = self._redactor.redact_mapping(details) if details else {}
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.INCONCLUSIVE,
            replay_result=fail_replay,
            runtime_artifacts={
                "reason": reason_code,
                "probe_synthesized": False,
                "sandbox_tier": self.SANDBOX_TIER.value,
                **redacted_details,
            },
            error_message=(
                "No live probe matches the task hypothesis."
                if reason_code == "no_probe_match"
                else f"Live probe resolution failed: {reason_code}"
            ),
            evidences=fail_evidences,
            round_index=task.round_index,
            project_id=self._project_id,
        )

    def _build_transport_error_observation(
        self,
        chain: AttackChain,
        task: VerificationTask,
        profile: LiveProbeProfile,
        effective: LiveProbe,
        synthesized: bool,
        result: dict[str, Any],
    ) -> ExecutionObservation:
        waf_response: ProbeResponse = result["waf_response"]
        direct_response: ProbeResponse = result["direct_response"]
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.ENV_ERROR,
            runtime_artifacts={
                "transport_ok": False,
                "waf_error": self._redactor.redact_text(waf_response.error),
                "direct_error": self._redactor.redact_text(direct_response.error),
                "waf_status": waf_response.status,
                "direct_status": direct_response.status,
                "entry_point": effective.entry_point,
                "vuln_type": effective.vuln_type,
                "profile_id": profile.profile_id,
                "probe_synthesized": synthesized,
                "probe_id": effective.probe_id,
                "method": effective.method,
                "synthesized_probes_executed": self.synthesized_probes_executed,
                "sandbox_tier": self.SANDBOX_TIER.value,
            },
            error_message=self._redactor.redact_text(str(result["transport_error"])),
            evidences=self._evidences(result),
            round_index=task.round_index,
            project_id=self._project_id,
        )

    def _build_task_observation(
        self,
        chain: AttackChain,
        task: VerificationTask,
        profile: LiveProbeProfile,
        effective: LiveProbe,
        synthesized: bool,
        details: dict[str, Any],
        overrides: dict[str, Any],
        result: dict[str, Any],
        *,
        is_closure: bool,
        remediation: RemediationOption | None,
    ) -> ExecutionObservation:
        waf_response: ProbeResponse = result["waf_response"]
        matched: tuple[str, ...] = tuple(result.get("matched_rule_ids") or ())
        evidences = list(self._evidences(result))
        if synthesized:
            evidences.append(
                Evidence(
                    source="live-target-probe:synthesized",
                    location=f"{effective.probe_id}@{effective.entry_point}",
                    summary=(
                        f"Synthesized {effective.method} probe '{effective.probe_id}' "
                        f"({effective.vuln_type}) via carrier={details.get('carrier', 'query')} "
                        f"param={details.get('param', 'payload')}"
                    ),
                )
            )
        effective_gate_id = task.gate_id or (
            f"closure:{remediation.action_type}"
            if is_closure and remediation is not None
            else "gate-p3-waf"
        )
        unverified_sink = not result["waf_blocked"] and not result.get("sink_evaluated")
        if unverified_sink:
            evidences.append(
                Evidence(
                    source="live-target-probe:sink",
                    location=f"{effective.probe_id}@{effective.entry_point}",
                    summary=(
                        "WAF did not block and sink predicate was not evaluated "
                        f"({result['sink_reason']}); probe verdict is inconclusive"
                    ),
                )
            )
        closure_verified = (
            False if unverified_sink else bool(result["waf_blocked"] or not result["sink_triggered"])
        )
        if is_closure and remediation is not None:
            evidences.append(
                Evidence(
                    source="live-target-probe:closure",
                    location=f"remediation:{remediation.action_type}",
                    summary=(
                        f"Replayed '{remediation.title}' probe after remediation: "
                        f"waf_blocked={bool(result['waf_blocked'])}, "
                        f"sink_triggered={bool(result['sink_triggered'])}, "
                        f"closure_verified={closure_verified}"
                        + (
                            "; sink predicate not evaluated, closure unverified"
                            if unverified_sink
                            else ""
                        )
                    ),
                )
            )
        replay = SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id=effective_gate_id,
            waf_blocked=bool(result["waf_blocked"]),
            sink_triggered=bool(result["sink_triggered"]),
            http_status=waf_response.status,
            matched_rule_ids=matched,
            evidences=tuple(evidences),
            probe_executed=not unverified_sink,
            sandbox_tier=self.SANDBOX_TIER,
        )
        payload_summary = self._summarize_payload_tested(effective, details)
        canonical_payload = (
            chain.exploit_hypothesis.minimal_payload
            if chain.exploit_hypothesis is not None
            else None
        )
        encoding = str(overrides.get("encoding") or "").strip()
        agent_mutated_override = any(
            k in overrides and overrides[k] is not None
            for k in ("payload", "params", "body", "json")
        )
        task_hyp_payload = (
            task.hypothesis.minimal_payload if task.hypothesis is not None else None
        )
        if (
            (bool(result["waf_blocked"]) and bool(result["sink_triggered"]))
            or (
                not synthesized
                and not agent_mutated_override
                and (task_hyp_payload is None or task_hyp_payload == canonical_payload)
            )
        ):
            canonical_match = True
        else:
            if "payload" in overrides and overrides["payload"] is not None:
                tested_raw = str(overrides["payload"])
            elif task_hyp_payload is not None:
                tested_raw = task_hyp_payload
            elif details.get("injected_payload"):
                tested_raw = str(details["injected_payload"])
            else:
                tested_raw = str(payload_summary)
            canonical_match = canonical_payload_match(tested_raw, canonical_payload, encoding)

        artifacts: dict[str, Any] = {
            "http_status": waf_response.status,
            "waf_blocked": result["waf_blocked"],
            "sink_triggered": result["sink_triggered"],
            "sink_evaluated": bool(result.get("sink_evaluated")),
            "block_reason": result["block_reason"],
            "sink_reason": result["sink_reason"],
            "entry_point": effective.entry_point,
            "vuln_type": effective.vuln_type,
            "payload_tested": payload_summary,
            "canonical_payload_match": canonical_match,
            "event_id": result["event_id"],
            "profile_id": profile.profile_id,
            "probe_synthesized": synthesized,
            "probe_id": effective.probe_id,
            "method": effective.method,
            "synthesized_probes_executed": self.synthesized_probes_executed,
            "sandbox_tier": self.SANDBOX_TIER.value,
        }
        if is_closure and remediation is not None:
            artifacts.update(
                {
                    "remediation_action_type": remediation.action_type,
                    "remediation_title": remediation.title,
                    "closure_verified": closure_verified,
                }
            )
        if unverified_sink:
            artifacts["reason"] = "unconfigured_or_invalid_sink_predicate"
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=effective_gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                replay_result=replay,
                runtime_artifacts=artifacts,
                error_message=(
                    f"WAF did not block and sink predicate was not evaluated: {result['sink_reason']}"
                ),
                evidences=tuple(evidences),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        outcome = (
            ObservationOutcome.BLOCKED
            if (result["waf_blocked"] or not result["sink_triggered"])
            else ObservationOutcome.TRIGGERED
        )
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=effective_gate_id,
            outcome=outcome,
            replay_result=replay,
            runtime_artifacts=artifacts,
            evidences=tuple(evidences),
            round_index=task.round_index,
            project_id=self._project_id,
        )

    def replay_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: Any = None,
    ) -> ExecutionObservation:
        """Execute a verification task against the live lab target."""
        if cancel_event is not None and getattr(cancel_event, "is_set", lambda: False)():
            return self._build_inconclusive_observation(
                chain,
                task,
                runtime_artifacts={"cancelled": True, "stage": task.stage.value},
                error_message="Verification task cancelled before execution.",
                evidence_summary="Task cancelled via cooperative cancel_event before replay",
            )

        is_closure = task.kind == VerificationTaskKind.CLOSURE_REGRESSION
        remediation: RemediationOption | None = None
        overrides = dict(task.probe_overrides or {})
        if is_closure:
            remediation = _parse_remediation_override(overrides.get("remediation"))
            if remediation is None:
                return self._build_inconclusive_observation(
                    chain,
                    task,
                    runtime_artifacts={"reason": "missing_remediation_override"},
                    error_message="CLOSURE_REGRESSION task missing valid remediation override.",
                    evidence_summary="Missing or invalid remediation payload in CLOSURE_REGRESSION task",
                )

        if (
            not is_closure
            and task.stage == KillChainStage.EDR_EVASION
            and self._edr_observer is not None
        ):
            return self._replay_edr_evasion_task(chain, task)

        if not is_closure and task.stage not in self.supported_stages:
            return self._build_inconclusive_observation(
                chain,
                task,
                runtime_artifacts={
                    "stage": task.stage.value,
                    "gate_id": task.gate_id,
                    "reason": "unsupported_stage_for_live_sandbox",
                },
                error_message=(
                    "LiveHttpSandbox verifies WAF and code-entry stages only; stage "
                    f"'{task.stage.value}' requires topology or runtime confirmation."
                ),
                evidence_summary=f"Stage '{task.stage.value}' is outside the live sandbox scope",
                evidence_location=f"task:{task.task_id}/{task.stage.value}",
            )

        profile = self._profile
        if profile is None:
            return self._build_inconclusive_observation(
                chain,
                task,
                runtime_artifacts={"reason": "missing_probe_profile"},
                error_message="LiveHttpSandbox requires a probe profile.",
                evidence_summary="No probe profile configured for the live sandbox",
            )

        hypothesis = task.hypothesis or chain.exploit_hypothesis
        effective, synthesized, fail_reason, details = self._resolve_probe(
            chain, hypothesis, overrides
        )
        if effective is None:
            return self._build_probe_failure_observation(chain, task, fail_reason, details)

        result = self._execute(effective)
        if not result["transport_ok"]:
            return self._build_transport_error_observation(
                chain, task, profile, effective, synthesized, result
            )
        return self._build_task_observation(
            chain,
            task,
            profile,
            effective,
            synthesized,
            details,
            overrides,
            result,
            is_closure=is_closure,
            remediation=remediation,
        )

    def verify_benign_control(
        self,
        chain: AttackChain,
    ) -> tuple[bool | None, tuple[Evidence, ...]]:
        """Execute the probe's benign control request (if declared) to prevent destructive fixes."""
        profile = self._profile
        if profile is None:
            return None, ()
        executed_probe, _synthesized, _fail_reason, _details = self._resolve_probe(
            chain, chain.exploit_hypothesis, {}
        )
        if executed_probe is None or executed_probe.control is None:
            return None, ()

        ctrl = executed_probe.control
        method = ctrl.method or executed_probe.method
        entry_point = ctrl.entry_point or executed_probe.entry_point
        ctrl_auth_profile = ctrl.auth_profile or executed_probe.auth_profile
        headers = self._resolve_request_headers(ctrl.headers, ctrl_auth_profile)
        resp = self._request(
            method,
            profile.waf_base_url,
            entry_point,
            ctrl.params,
            headers,
            ctrl.body,
            host_header=profile.waf_host_header,
            timeout=profile.timeout,
        )
        if (
            self._auth_provider is not None
            and resp.status == 401
            and self._auth_provider.can_refresh(ctrl_auth_profile or None)
        ):
            refreshed = self._resolve_request_headers(
                ctrl.headers,
                ctrl_auth_profile,
                force_refresh=True,
            )
            resp = self._request(
                method,
                profile.waf_base_url,
                entry_point,
                ctrl.params,
                refreshed,
                ctrl.body,
                host_header=profile.waf_host_header,
                timeout=profile.timeout,
            )
        if not resp.ok:
            reason = self._redactor.redact_text(resp.error or f"status={resp.status}")
            ev = Evidence(
                source="live-target-probe:control",
                location=f"{executed_probe.probe_id}@{entry_point}",
                summary=(
                    f"Benign control request {method} {entry_point} failed transport check: {reason}"
                ),
            )
            return False, (ev,)

        blocked, block_reason = self._classify(executed_probe, resp)
        status_ok = resp.status in ctrl.expected_status
        passed = bool(status_ok and not blocked)
        ev = Evidence(
            source="live-target-probe:control",
            location=f"{executed_probe.probe_id}@{entry_point}",
            summary=(
                f"Benign control request {method} {entry_point} returned status={resp.status} "
                f"(expected={list(ctrl.expected_status)}, waf_blocked={blocked}"
                + (f": {block_reason}" if blocked else "")
                + f") -> control_passed={passed}"
            ),
        )
        return passed, (ev,)

    def verify_closure(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        """Re-run the live probe to confirm a remediation broke the chain.

        The remediation itself is applied by the operator (patch in the target
        host, WAF rule in the console, agent policy on the endpoint); this
        sandbox only observes the new behaviour and never mutates the target.
        """
        replay = self.replay_chain(chain, prefer_recorded=True)
        attack_broken = (
            bool(replay.waf_blocked or not replay.sink_triggered) if replay.probe_executed else False
        )
        control_passed, control_evidences = self.verify_benign_control(chain)
        closed = bool(attack_broken and control_passed is not False)
        control_state = (
            "passed"
            if control_passed is True
            else ("failed" if control_passed is False else "skipped")
        )
        evidences = list(replay.evidences)
        evidences.extend(control_evidences)
        evidences.append(
            Evidence(
                source="live-target-probe:closure",
                location=f"remediation:{remediation.action_type}",
                summary=(
                    f"Replayed '{remediation.title}' probe after remediation: "
                    f"waf_blocked={replay.waf_blocked}, sink_triggered={replay.sink_triggered}, "
                    f"control_check={control_state}, closure_verified={closed}"
                    + ("" if replay.probe_executed else "; no probe executed, closure unverified")
                ),
            )
        )
        return ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=closed,
            replay_result=replay,
            evidences=tuple(evidences),
            control_passed=control_passed,
        )


__all__ = [
    "BenignControlSpec",
    "DEFAULT_BLOCKED_STATUS",
    "DEFAULT_EVENT_PATTERN",
    "DEFAULT_MAX_SYNTHESIZED_PROBES",
    "LiveHttpSandbox",
    "LiveProbe",
    "LiveProbeProfile",
    "ProbeResponse",
    "ProbeSynthesisResult",
    "SAFE_SYNTHESIS_METHODS",
    "SYNTHESIS_CANARY_TOKEN",
    "UnsafeTargetURLError",
    "WAF_BACKEND_PRESETS",
    "WafBackendCriteria",
    "evaluate_sink",
    "is_destructive_payload",
    "load_probe_profile",
    "normalize_matched_rule_ids",
    "resolve_waf_criteria",
    "synthesize_live_probe",
    "validate_target_url",
]
