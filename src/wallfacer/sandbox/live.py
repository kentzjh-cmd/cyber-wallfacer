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

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore import RegexRedactor, enforce_verdict_evidence
from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
)

DEFAULT_BLOCKED_STATUS: tuple[int, ...] = (403, 406, 302)
DEFAULT_EVENT_PATTERN = r"event_id:\s*([a-f0-9]{8,})"
BODY_SNIPPET_LIMIT = 400
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


class UnsafeTargetURLError(ValueError):
    """Raised when a live sandbox target URL violates local/private safety guardrails."""


def _parse_remediation_override(raw: Any) -> RemediationOption | None:
    if isinstance(raw, RemediationOption):
        return raw
    if not isinstance(raw, dict):
        return None
    try:
        target_raw = raw.get("target_stage")
        return RemediationOption(
            layer=ControlLayer(str(raw["layer"]).strip()),
            title=str(raw["title"]).strip(),
            action_type=str(raw["action_type"]).strip(),
            estimated_cost=str(raw.get("estimated_cost", "medium")),
            patch_preview=str(raw.get("patch_preview", "")),
            target_stage=KillChainStage(str(target_raw).strip()) if target_raw else None,
            time_to_apply=str(raw.get("time_to_apply", "minutes")),
        )
    except (KeyError, TypeError, ValueError):
        return None


def validate_target_url(
    url: str,
    *,
    allow_remote: bool = False,
    label: str = "target",
) -> str:
    """Validate that a live probe URL uses HTTP(S) and stays within safe targets.

    By default only loopback hosts (``127.0.0.0/8``, ``localhost``, ``::1``) and
    RFC1918 private IPv4 ranges are allowed so misconfigured URLs cannot send live
    attack payloads to production or link-local metadata endpoints. Pass
    ``allow_remote=True`` to explicitly opt in to remote/DNS targets.
    """
    cleaned = str(url or "").strip()
    if not cleaned:
        raise UnsafeTargetURLError(f"{label} URL must not be empty")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UnsafeTargetURLError(
            f"{label} URL {cleaned!r} must use http or https (got {parsed.scheme!r})"
        )
    hostname = parsed.hostname
    if not hostname:
        raise UnsafeTargetURLError(f"{label} URL {cleaned!r} is missing a host")
    if allow_remote:
        return cleaned

    host = hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return cleaned
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise UnsafeTargetURLError(
            f"{label} URL {cleaned!r} targets non-local host {hostname!r}; only loopback "
            "or RFC1918 private addresses are allowed unless allow_remote=True"
        ) from exc

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip.is_loopback:
        return cleaned
    if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _RFC1918_NETWORKS):
        return cleaned

    raise UnsafeTargetURLError(
        f"{label} URL {cleaned!r} targets disallowed address {str(ip)!r}; only http/https "
        "loopback or RFC1918 private addresses are allowed unless allow_remote=True"
    )


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce ``validate_target_url`` before following HTTP redirects."""

    def __init__(self, *, allow_remote: bool = False) -> None:
        super().__init__()
        self._allow_remote = allow_remote

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_target_url(
            newurl,
            allow_remote=self._allow_remote,
            label="redirect_target",
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _normalize_entry_point(path: str) -> str:
    """Normalize an HTTP path for deterministic comparison."""
    cleaned = path.strip()
    if len(cleaned) > 1:
        cleaned = cleaned.rstrip("/")
    return cleaned


def _entry_point_prefix_match(probe_path: str, hypothesis_path: str) -> bool:
    """Return True when two concrete non-root paths match by path-segment prefix."""
    p = _normalize_entry_point(probe_path)
    h = _normalize_entry_point(hypothesis_path)
    if not p or not h or p == "/" or h == "/":
        return False
    return h.startswith(p + "/") or p.startswith(h + "/")


@dataclass(frozen=True)
class LiveProbe:
    """One replayable request against the live lab target."""

    probe_id: str
    vuln_type: str
    entry_point: str
    method: str = "GET"
    params: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    blocked_status: tuple[int, ...] = DEFAULT_BLOCKED_STATUS
    block_markers: tuple[str, ...] = ()
    event_id_pattern: str = DEFAULT_EVENT_PATTERN
    sink: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    wildcard: bool = False

    @property
    def is_wildcard(self) -> bool:
        """Return whether this probe explicitly opts into cross-endpoint matching."""
        return self.wildcard or self.entry_point.strip() in ("*", "/*")

    def with_overrides(
        self,
        payload: str | None = None,
        entry_point: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> LiveProbe:
        """Return a copy of this probe with replay overrides applied."""
        params = dict(self.params)
        if payload is not None:
            if "q" in params:
                params["q"] = payload
            else:
                params["payload"] = payload
        return LiveProbe(
            probe_id=self.probe_id,
            vuln_type=self.vuln_type,
            entry_point=entry_point or self.entry_point,
            method=self.method,
            params=params,
            headers={**self.headers, **(headers or {})},
            body=self.body,
            blocked_status=self.blocked_status,
            block_markers=self.block_markers,
            event_id_pattern=self.event_id_pattern,
            sink=dict(self.sink),
            description=self.description,
            wildcard=self.wildcard,
        )


@dataclass(frozen=True)
class LiveProbeProfile:
    """Probe profile describing the live lab endpoints and payloads."""

    profile_id: str
    waf_base_url: str
    direct_base_url: str
    waf_host_header: str = ""
    timeout: int = 15
    probes: tuple[LiveProbe, ...] = ()

    def select(self, hypothesis: ExploitHypothesis | None) -> LiveProbe | None:
        """Pick the probe matching a hypothesis without cross-endpoint misattribution.

        Matches concrete probes by exact entry point or path-segment prefix first
        (requiring compatible ``vuln_type`` when specified). Only explicit wildcard
        probes (``wildcard=True`` or ``entry_point`` in ``("*", "/*")``) may
        match purely by ``vuln_type`` across paths. Otherwise ``None`` is returned.
        """
        if not self.probes or hypothesis is None:
            return None
        entry_point = hypothesis.entry_point.strip()
        vuln_type = hypothesis.vuln_type.strip().lower()

        def _vuln_compatible(probe: LiveProbe) -> bool:
            probe_vuln = probe.vuln_type.strip().lower()
            if not vuln_type or vuln_type == "unknown" or not probe_vuln or probe_vuln == "unknown":
                return True
            return probe_vuln == vuln_type

        if entry_point:
            norm_hyp = _normalize_entry_point(entry_point)
            for probe in self.probes:
                if (
                    not probe.is_wildcard
                    and _normalize_entry_point(probe.entry_point) == norm_hyp
                    and _vuln_compatible(probe)
                ):
                    return probe
            for probe in self.probes:
                if (
                    not probe.is_wildcard
                    and _entry_point_prefix_match(probe.entry_point, entry_point)
                    and _vuln_compatible(probe)
                ):
                    return probe

        if vuln_type:
            for probe in self.probes:
                if probe.is_wildcard and probe.vuln_type.strip().lower() == vuln_type:
                    return probe
        return None


@dataclass(frozen=True)
class ProbeResponse:
    """Outcome of a single HTTP request issued by the sandbox."""

    url: str
    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)
    error: str = ""

    @property
    def ok(self) -> bool:
        """Return whether the request completed with an HTTP status and no transport error."""
        return not self.error and self.status > 0


def load_probe_profile(path: str | Path, *, allow_remote: bool = False) -> LiveProbeProfile:
    """Load and validate a probe profile from a JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    waf = raw.get("waf") or {}
    direct = raw.get("direct") or {}
    waf_base_url = validate_target_url(
        str(waf.get("base_url") or ""),
        allow_remote=allow_remote,
        label="waf.base_url",
    )
    direct_base_url = validate_target_url(
        str(direct.get("base_url") or ""),
        allow_remote=allow_remote,
        label="direct.base_url",
    )
    probes: list[LiveProbe] = []
    for item in raw.get("probes", []):
        probes.append(
            LiveProbe(
                probe_id=str(item.get("probe_id") or f"probe-{len(probes) + 1}"),
                vuln_type=str(item.get("vuln_type") or "unknown"),
                entry_point=str(item.get("entry_point") or "/"),
                method=str(item.get("method") or "GET").upper(),
                params={str(k): str(v) for k, v in (item.get("params") or {}).items()},
                headers={str(k): str(v) for k, v in (item.get("headers") or {}).items()},
                body=item.get("body"),
                blocked_status=tuple(
                    int(v) for v in item.get("blocked_status", DEFAULT_BLOCKED_STATUS)
                ),
                block_markers=tuple(str(v) for v in item.get("block_markers", [])),
                event_id_pattern=str(item.get("event_id_pattern") or DEFAULT_EVENT_PATTERN),
                sink=dict(item.get("sink") or {}),
                description=str(item.get("description") or ""),
                wildcard=bool(item.get("wildcard", False)),
            )
        )
    return LiveProbeProfile(
        profile_id=str(raw.get("profile_id") or Path(path).stem),
        waf_base_url=waf_base_url,
        direct_base_url=direct_base_url,
        waf_host_header=str(waf.get("host_header") or ""),
        timeout=int(raw.get("timeout") or 15),
        probes=tuple(probes),
    )


def _walk_path(payload: Any, path: str) -> Any:
    """Resolve a dotted path inside a decoded JSON payload."""
    current = payload
    if not path:
        return current
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else None
        else:
            return None
        if current is None:
            return None
    return current


def evaluate_sink(spec: dict[str, Any], response: ProbeResponse) -> tuple[bool, str]:
    """Evaluate the sink predicate of a probe against a response.

    Supported predicate types:

    ``json_min_items``
        the JSON value at ``path`` is a list with at least ``value`` items,
    ``json_contains``
        the JSON value at ``path`` contains ``value``,
    ``status_in``
        the HTTP status is one of ``value``,
    ``body_regex``
        the body matches the regular expression ``value``.
    """
    kind = str(spec.get("type") or "status_in")
    if kind == "status_in":
        expected = spec.get("value")
        codes = [int(v) for v in expected] if isinstance(expected, list) else [int(expected or 0)]
        matched = response.status in codes
        return matched, f"status={response.status} expected_one_of={codes}"
    if kind == "body_regex":
        pattern = str(spec.get("value") or "")
        matched = bool(re.search(pattern, response.body, re.DOTALL))
        return matched, f"body_regex={pattern!r} matched={matched}"
    try:
        payload = json.loads(response.body)
    except (json.JSONDecodeError, ValueError):
        return False, "response body is not valid JSON"
    path = str(spec.get("path") or "")
    value = _walk_path(payload, path)
    if kind == "json_min_items":
        if isinstance(value, list):
            count = len(value)
            threshold = int(spec.get("value") or 1)
            return count >= threshold, f"items={count} threshold={threshold}"
        return False, f"value at {path!r} is not a list"
    if kind == "json_contains":
        needle = str(spec.get("value") or "")
        if isinstance(value, str):
            return needle in value, f"contains={needle in value}"
        if isinstance(value, list):
            return any(needle in str(item) for item in value), f"contains={needle!r}"
        return False, f"value at {path!r} is not a string or list"
    return False, f"unsupported sink predicate '{kind}'"


class LiveHttpSandbox:
    """Verification sandbox that replays probes against the live lab target."""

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
        self._redactor = RegexRedactor()

    @property
    def supported_stages(self) -> frozenset[KillChainStage]:
        """Return Kill Chain stages deterministically evaluable by this sandbox."""
        return self.SUPPORTED_STAGES

    @property
    def profile(self) -> LiveProbeProfile | None:
        """Return the configured live probe profile."""
        return self._profile

    @property
    def allow_remote(self) -> bool:
        """Return whether non-local/non-RFC1918 probe targets are permitted."""
        return self._allow_remote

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
            opener = urllib.request.build_opener(
                _SafeRedirectHandler(allow_remote=self._allow_remote)
            )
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

    def _classify(self, probe: LiveProbe, response: ProbeResponse) -> tuple[bool, str]:
        """Return whether a response was blocked by the WAF."""
        if response.status in probe.blocked_status:
            return True, f"http status {response.status} is a WAF block status"
        lowered = response.body.lower()
        for marker in probe.block_markers:
            if marker.lower() in lowered:
                return True, f"body contains WAF block marker {marker!r}"
        return False, f"http status {response.status} without WAF block marker"

    @staticmethod
    def _event_id(probe: LiveProbe, response: ProbeResponse) -> str:
        match = re.search(probe.event_id_pattern, response.body)
        return match.group(1) if match else ""

    # -- probe execution -------------------------------------------------------
    def _execute(self, probe: LiveProbe) -> dict[str, Any]:
        """Run one probe against the WAF entry and the direct target."""
        profile = self._profile
        if profile is None:
            raise RuntimeError("LiveHttpSandbox requires a probe profile")

        waf_response = self._request(
            probe.method,
            profile.waf_base_url,
            probe.entry_point,
            probe.params,
            probe.headers,
            probe.body,
            host_header=profile.waf_host_header,
            timeout=profile.timeout,
        )
        direct_response = self._request(
            probe.method,
            profile.direct_base_url,
            probe.entry_point,
            probe.params,
            probe.headers,
            probe.body,
            timeout=profile.timeout,
        )

        transport_errors: list[str] = []
        if not waf_response.ok:
            reason = waf_response.error or f"status={waf_response.status}"
            transport_errors.append(f"waf request failed ({waf_response.url}): {reason}")
            blocked = False
            block_reason = f"transport error: {reason}"
            event_id = ""
        else:
            blocked, block_reason = self._classify(probe, waf_response)
            event_id = self._event_id(probe, waf_response)

        if not direct_response.ok:
            reason = direct_response.error or f"status={direct_response.status}"
            transport_errors.append(f"direct request failed ({direct_response.url}): {reason}")
            sink_triggered = False
            sink_reason = f"transport error: {reason}"
        else:
            sink_triggered = False
            sink_reason = "no sink predicate configured"
            if probe.sink:
                sink_triggered, sink_reason = evaluate_sink(probe.sink, direct_response)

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
            "event_id": event_id,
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

        waf_summary = (
            f"WAF entry unreachable ({waf_err or 'status=' + str(waf_response.status)}); "
            f"probe={probe.probe_id}"
            if not waf_response.ok
            else (
                f"WAF entry answered {waf_response.status} "
                f"({result['block_reason']}); probe={probe.probe_id}"
                + (f"; event_id={event_id}" if event_id else "")
            )
        )
        direct_summary = (
            f"Direct target unreachable ({direct_err or 'status=' + str(direct_response.status)}); "
            f"probe={probe.probe_id}"
            if not direct_response.ok
            else (
                f"Direct target answered {direct_response.status}; "
                f"sink_triggered={result['sink_triggered']} ({result['sink_reason']})"
            )
        )
        transport_ok = bool(result.get("transport_ok", waf_response.ok and direct_response.ok))
        compare_summary = (
            f"waf_blocked={result['waf_blocked']}, "
            f"sink_triggered={result['sink_triggered']}; "
            + ("" if transport_ok else f"transport_error={redactor.redact_text(str(result.get('transport_error', '')))!r}; ")
            + f"waf_body={waf_snippet!r}; direct_body={direct_snippet!r}"
        )

        return (
            Evidence(
                source="live-target-probe:waf",
                location=waf_response.url,
                summary=waf_summary,
                raw_ref=event_id or None,
            ),
            Evidence(
                source="live-target-probe:direct",
                location=direct_response.url,
                summary=direct_summary,
            ),
            Evidence(
                source="live-target-probe:compare",
                location=f"{probe.probe_id}@{probe.entry_point}",
                summary=compare_summary,
            ),
        )

    # -- VerificationSandbox contract ------------------------------------------
    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        """Replay the chain hypothesis against the live WAF and target."""
        hypothesis = chain.exploit_hypothesis
        probe = self._profile.select(hypothesis) if self._profile else None
        if probe is None:
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=None,
                matched_rule_ids=(),
                evidences=(
                    Evidence(
                        source="live-target-probe",
                        location="probe-profile",
                        summary=(
                            "No live probe is configured for this chain; the WAF control "
                            "stays unverified"
                        ),
                    ),
                ),
                probe_executed=False,
            )
        selected_wildcard = probe.is_wildcard
        hypothesis_entry = str(hypothesis.entry_point if hypothesis else "").strip()
        executed_probe = (
            probe.with_overrides(entry_point=hypothesis_entry)
            if selected_wildcard and hypothesis_entry.startswith("/")
            else probe
        )
        result = self._execute(executed_probe)
        waf_response: ProbeResponse = result["waf_response"]
        matched = (f"event:{result['event_id']}",) if result["event_id"] else ()
        evidences = list(self._evidences(result))
        if selected_wildcard or (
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
            )
        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            waf_blocked=bool(result["waf_blocked"]),
            sink_triggered=bool(result["sink_triggered"]),
            http_status=waf_response.status,
            matched_rule_ids=matched,
            evidences=tuple(evidences),
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        """Replay the live probe for ``gate`` and record the verdict.

        A chain without a matching probe keeps its static verdict: the absence
        of a probe carries no information about whether the control works.
        """
        replay = self.replay_chain(chain)
        if not replay.probe_executed:
            gate.verification_level = VerificationLevel.STATIC_ANALYSIS
            gate.verdict = GateVerdict.UNKNOWN
            gate.evidences.extend(replay.evidences)
            enforce_verdict_evidence(gate)
            return gate
        gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        gate.verdict = (
            GateVerdict.BLOCKED
            if (replay.waf_blocked or not replay.sink_triggered)
            else GateVerdict.BYPASSED
        )
        gate.evidences.extend(replay.evidences)
        enforce_verdict_evidence(gate)
        chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        chain.refresh_status()
        return gate

    def replay_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: Any = None,
    ) -> ExecutionObservation:
        """Execute a verification task against the live lab target."""
        if cancel_event is not None and getattr(cancel_event, "is_set", lambda: False)():
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={"cancelled": True, "stage": task.stage.value},
                error_message="Verification task cancelled before execution.",
                evidences=(
                    Evidence(
                        source="live-target-probe",
                        location=f"task:{task.task_id}",
                        summary="Task cancelled via cooperative cancel_event before replay",
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        is_closure = task.kind == VerificationTaskKind.CLOSURE_REGRESSION
        remediation: RemediationOption | None = None
        overrides = dict(task.probe_overrides or {})
        if is_closure:
            remediation = _parse_remediation_override(overrides.get("remediation"))
            if remediation is None:
                return ExecutionObservation(
                    task_id=task.task_id,
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    outcome=ObservationOutcome.INCONCLUSIVE,
                    runtime_artifacts={"reason": "missing_remediation_override"},
                    error_message="CLOSURE_REGRESSION task missing valid remediation override.",
                    evidences=(
                        Evidence(
                            source="live-target-probe",
                            location=f"task:{task.task_id}",
                            summary="Missing or invalid remediation payload in CLOSURE_REGRESSION task",
                        ),
                    ),
                    round_index=task.round_index,
                    project_id=self._project_id,
                )

        if not is_closure and task.stage not in self.SUPPORTED_STAGES:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={
                    "stage": task.stage.value,
                    "gate_id": task.gate_id,
                    "reason": "unsupported_stage_for_live_sandbox",
                },
                error_message=(
                    "LiveHttpSandbox verifies WAF and code-entry stages only; stage "
                    f"'{task.stage.value}' requires topology or runtime confirmation."
                ),
                evidences=(
                    Evidence(
                        source="live-target-probe",
                        location=f"task:{task.task_id}/{task.stage.value}",
                        summary=(
                            f"Stage '{task.stage.value}' is outside the live sandbox scope"
                        ),
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        profile = self._profile
        if profile is None:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={"reason": "missing_probe_profile"},
                error_message="LiveHttpSandbox requires a probe profile.",
                evidences=(
                    Evidence(
                        source="live-target-probe",
                        location=f"task:{task.task_id}",
                        summary="No probe profile configured for the live sandbox",
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        hypothesis = task.hypothesis or chain.exploit_hypothesis
        probe = profile.select(hypothesis)
        if probe is None:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={"reason": "no_probe_match"},
                error_message="No live probe matches the task hypothesis.",
                evidences=(
                    Evidence(
                        source="live-target-probe",
                        location=f"task:{task.task_id}",
                        summary="No live probe matches the hypothesis",
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        payload = str(overrides["payload"]) if "payload" in overrides else None
        entry_point = str(overrides["entry_point"]) if "entry_point" in overrides else None
        if entry_point is None and probe.is_wildcard and hypothesis is not None:
            hyp_entry = hypothesis.entry_point.strip()
            if hyp_entry.startswith("/"):
                entry_point = hyp_entry
        raw_headers = overrides.get("headers")
        headers = (
            {str(k): str(v) for k, v in raw_headers.items()}
            if isinstance(raw_headers, dict)
            else {}
        )
        effective = probe.with_overrides(
            payload=payload,
            entry_point=entry_point,
            headers=headers,
        )

        result = self._execute(effective)
        waf_response: ProbeResponse = result["waf_response"]
        direct_response: ProbeResponse = result["direct_response"]
        if not result["transport_ok"]:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.ENV_ERROR,
                runtime_artifacts={
                    "transport_ok": False,
                    "waf_error": waf_response.error,
                    "direct_error": direct_response.error,
                    "waf_status": waf_response.status,
                    "direct_status": direct_response.status,
                    "entry_point": effective.entry_point,
                    "vuln_type": effective.vuln_type,
                    "profile_id": profile.profile_id,
                },
                error_message=str(result["transport_error"]),
                evidences=self._evidences(result),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        matched = (f"event:{result['event_id']}",) if result["event_id"] else ()
        base_evidences = self._evidences(result)
        effective_gate_id = task.gate_id or (
            f"closure:{remediation.action_type}" if is_closure and remediation is not None else "gate-p3-waf"
        )
        replay = SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id=effective_gate_id,
            waf_blocked=bool(result["waf_blocked"]),
            sink_triggered=bool(result["sink_triggered"]),
            http_status=waf_response.status,
            matched_rule_ids=matched,
            evidences=base_evidences,
            probe_executed=True,
        )
        evidences = list(base_evidences)
        artifacts: dict[str, Any] = {
            "http_status": waf_response.status,
            "waf_blocked": result["waf_blocked"],
            "sink_triggered": result["sink_triggered"],
            "block_reason": result["block_reason"],
            "sink_reason": result["sink_reason"],
            "entry_point": effective.entry_point,
            "vuln_type": effective.vuln_type,
            "payload_tested": effective.params,
            "event_id": result["event_id"],
            "profile_id": profile.profile_id,
        }
        if is_closure and remediation is not None:
            closure_verified = bool(result["waf_blocked"] or not result["sink_triggered"])
            evidences.append(
                Evidence(
                    source="live-target-probe:closure",
                    location=f"remediation:{remediation.action_type}",
                    summary=(
                        f"Replayed '{remediation.title}' probe after remediation: "
                        f"waf_blocked={replay.waf_blocked}, sink_triggered={replay.sink_triggered}, "
                        f"closure_verified={closure_verified}"
                    ),
                )
            )
            artifacts.update(
                {
                    "remediation_action_type": remediation.action_type,
                    "remediation_title": remediation.title,
                    "closure_verified": closure_verified,
                }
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
        replay = self.replay_chain(chain)
        closed = (
            bool(replay.waf_blocked or not replay.sink_triggered) if replay.probe_executed else False
        )
        evidences = list(replay.evidences)
        evidences.append(
            Evidence(
                source="live-target-probe:closure",
                location=f"remediation:{remediation.action_type}",
                summary=(
                    f"Replayed '{remediation.title}' probe after remediation: "
                    f"waf_blocked={replay.waf_blocked}, sink_triggered={replay.sink_triggered}, "
                    f"closure_verified={closed}"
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
        )


__all__ = [
    "DEFAULT_BLOCKED_STATUS",
    "DEFAULT_EVENT_PATTERN",
    "LiveHttpSandbox",
    "LiveProbe",
    "LiveProbeProfile",
    "ProbeResponse",
    "UnsafeTargetURLError",
    "evaluate_sink",
    "load_probe_profile",
    "validate_target_url",
]
