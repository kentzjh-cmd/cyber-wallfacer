"""Pure-stdlib runtime EDR control plane simulator and alert-window contracts.

This module provides:

* :class:`EdrAlertRecord` and :class:`EdrAlertObservation`: normalized
  runtime alert telemetry returned by both the in-process
  :class:`MockEdrControlPlane` and the live read-only
  :class:`~wallfacer.collectors.live.wazuh.WazuhIndexerClient`.
* :class:`EdrObserver`: structural protocol consumed by sandboxes when observing
  whether a triggered sink emitted an enforced alert, a detect-only alert, or
  remained silent inside a replay time window.
* :class:`MockEdrControlPlane`: deterministic, zero-dependency EDR plane that
  exports snapshots matching ``EdrCollector`` / ``wazuh-edr.json`` field for
  field.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from wallfacer.collectors.live.wazuh import WAZUH_RULE_TACTICS


def _parse_iso_utc(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_iso_utc(value: datetime | str) -> str:
    return _parse_iso_utc(value).isoformat()


@dataclass(frozen=True, slots=True)
class EdrAlertRecord:
    """Normalized EDR runtime alert record within an observation window."""

    alert_id: str
    timestamp: str
    agent_id: str
    host: str
    rule_id: str
    rule_level: int = 0
    description: str = ""
    tactics: tuple[str, ...] = ()
    enforced: bool = False
    source: str = "mock-edr-plane"


@dataclass(frozen=True, slots=True)
class EdrAlertObservation:
    """Result of querying an EDR alert store for a replay time window."""

    window_start: str
    window_end: str
    alerts_found: int
    enforced: bool
    matched_rule_ids: tuple[str, ...] = ()
    alerts: tuple[EdrAlertRecord, ...] = ()
    source: str = "mock-edr-plane"
    summary: str = ""
    query_error: str = ""


class EdrObserver(Protocol):
    """Protocol for querying EDR runtime alerts inside a probe time window."""

    def query_alerts(
        self,
        window_start: datetime | str,
        window_end: datetime | str,
        *,
        agent_id: str = "",
        host: str = "",
    ) -> EdrAlertObservation:
        """Query alerts emitted between ``window_start`` and ``window_end``."""
        ...


@dataclass
class _MockAgentState:
    agent_id: str
    name: str
    host: str
    service: str
    group: str
    agent_status: str = "online"
    cluster: str = "node01"
    version: str = "Wazuh v4.14.11"
    policy_id: str = "edr-wazuh-default"
    wazuh_agent_id: str = "004"
    last_keep_alive: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass
class _MockPolicyState:
    policy_id: str
    name: str
    policy_mode: str = "detect_only"
    covered_tactics: list[str] = field(default_factory=list)
    service: str = ""
    group: str = "default"
    provider: str = "wazuh"


class MockEdrControlPlane:
    """Pure-stdlib runtime EDR control plane with heartbeat, policy, and alerts."""

    def __init__(self, provider: str = "wazuh") -> None:
        self._provider = provider
        self._lock = threading.RLock()
        self._agents: dict[str, _MockAgentState] = {}
        self._policies: dict[str, _MockPolicyState] = {}
        self._alerts: list[EdrAlertRecord] = []

    def register_agent(
        self,
        agent_id: str,
        host: str,
        service: str = "default",
        *,
        status: str = "online",
        group: str = "default",
        name: str = "",
        cluster: str = "node01",
        version: str = "Wazuh v4.14.11",
        policy_id: str = "",
    ) -> None:
        """Register or update an endpoint EDR agent."""
        norm_status = str(status or "online").strip().lower()
        effective_policy_id = policy_id or f"edr-{self._provider}-{group}"
        short_id = agent_id.rsplit("-", 1)[-1] if "-" in agent_id else agent_id
        with self._lock:
            self._agents[agent_id] = _MockAgentState(
                agent_id=agent_id,
                name=name or host or agent_id,
                host=host,
                service=service or group,
                group=group,
                agent_status=norm_status,
                cluster=cluster,
                version=version,
                policy_id=effective_policy_id,
                wazuh_agent_id=short_id,
                last_keep_alive=datetime.now(timezone.utc).isoformat(),
            )
            if effective_policy_id not in self._policies:
                self._policies[effective_policy_id] = _MockPolicyState(
                    policy_id=effective_policy_id,
                    name=f"Wazuh policy for group {group}",
                    policy_mode="detect_only",
                    covered_tactics=[],
                    service=service,
                    group=group,
                    provider=self._provider,
                )

    def set_heartbeat(self, agent_id: str, status: str) -> None:
        """Update agent heartbeat connectivity status (``online`` or ``offline``)."""
        norm_status = str(status or "online").strip().lower()
        with self._lock:
            agent = self._agents.get(agent_id)
            if agent is None:
                raise KeyError(f"Unknown mock EDR agent: {agent_id!r}")
            agent.agent_status = norm_status
            agent.last_keep_alive = datetime.now(timezone.utc).isoformat()

    def set_policy(
        self,
        policy_id: str,
        name: str,
        policy_mode: str,
        covered_tactics: tuple[str, ...] | list[str] = (),
        *,
        service: str = "",
        group: str = "default",
    ) -> None:
        """Create or update an EDR enforcement policy (changes take effect immediately)."""
        norm_mode = str(policy_mode or "detect_only").strip().lower()
        if norm_mode not in {"block", "detect_only"}:
            norm_mode = "detect_only"
        tactics = sorted({str(t).strip() for t in covered_tactics if str(t).strip()})
        with self._lock:
            self._policies[policy_id] = _MockPolicyState(
                policy_id=policy_id,
                name=name,
                policy_mode=norm_mode,
                covered_tactics=tactics,
                service=service,
                group=group,
                provider=self._provider,
            )

    def _effective_policy(self, agent: _MockAgentState) -> _MockPolicyState | None:
        pol = self._policies.get(agent.policy_id)
        if pol is not None:
            return pol
        for candidate in self._policies.values():
            if candidate.group == agent.group or (
                agent.service and candidate.service == agent.service
            ):
                return candidate
        return None

    def record_alert(
        self,
        agent_id: str,
        rule_id: str,
        description: str,
        *,
        timestamp: datetime | str | None = None,
        rule_level: int = 10,
        tactics: tuple[str, ...] | list[str] | None = None,
    ) -> EdrAlertRecord:
        """Record an alert generated by ``agent_id`` against current policy state."""
        ts_str = _format_iso_utc(timestamp or datetime.now(timezone.utc))
        rule_str = str(rule_id)
        with self._lock:
            agent = self._agents.get(agent_id)
            if agent is None:
                raise KeyError(f"Unknown mock EDR agent: {agent_id!r}")
            if agent.agent_status != "online":
                raise RuntimeError(
                    f"Cannot record live alert for offline agent {agent_id!r}"
                )
            policy = self._effective_policy(agent)
            enforced = policy is not None and policy.policy_mode == "block"
            derived_tactics: list[str] = []
            mapped = WAZUH_RULE_TACTICS.get(rule_str)
            if mapped:
                derived_tactics.append(mapped)
            if tactics:
                for t in tactics:
                    clean = str(t).strip()
                    if clean and clean not in derived_tactics:
                        derived_tactics.append(clean)
            record = EdrAlertRecord(
                alert_id=f"alert-{uuid.uuid4().hex[:10]}",
                timestamp=ts_str,
                agent_id=agent.agent_id,
                host=agent.host,
                rule_id=rule_str,
                rule_level=int(rule_level),
                description=description,
                tactics=tuple(sorted(derived_tactics)),
                enforced=enforced,
                source="mock-edr-plane",
            )
            self._alerts.append(record)
            return record

    def query_alerts(
        self,
        window_start: datetime | str,
        window_end: datetime | str,
        *,
        agent_id: str = "",
        host: str = "",
    ) -> EdrAlertObservation:
        """Return alerts matching optional ``agent_id``/``host`` within the time window."""
        start_dt = _parse_iso_utc(window_start)
        end_dt = _parse_iso_utc(window_end)
        matched: list[EdrAlertRecord] = []
        with self._lock:
            for alert in self._alerts:
                ts_dt = _parse_iso_utc(alert.timestamp)
                if not (start_dt <= ts_dt <= end_dt):
                    continue
                if agent_id and alert.agent_id != agent_id:
                    continue
                if host and alert.host != host:
                    continue
                matched.append(alert)
        rule_ids = tuple(dict.fromkeys(a.rule_id for a in matched if a.rule_id))
        enforced = any(a.enforced for a in matched)
        return EdrAlertObservation(
            window_start=start_dt.isoformat(),
            window_end=end_dt.isoformat(),
            alerts_found=len(matched),
            enforced=enforced,
            matched_rule_ids=rule_ids,
            alerts=tuple(matched),
            source="mock-edr-plane",
            summary=(
                f"{len(matched)} alert(s) matched (enforced={enforced}, rules={list(rule_ids)})"
            ),
        )

    def export_snapshot(self) -> dict[str, Any]:
        """Export an ``EdrCollector`` snapshot contract matching ``wazuh-edr.json``."""
        with self._lock:
            policies_payload: list[dict[str, Any]] = []
            for pol in self._policies.values():
                entry: dict[str, Any] = {
                    "policy_id": pol.policy_id,
                    "name": pol.name,
                    "policy_mode": pol.policy_mode,
                    "covered_tactics": sorted(pol.covered_tactics),
                    "provider": pol.provider,
                }
                if pol.service:
                    entry["service"] = pol.service
                policies_payload.append(entry)

            agents_payload: list[dict[str, Any]] = []
            for agent in self._agents.values():
                eff_pol = self._effective_policy(agent)
                pol_mode = eff_pol.policy_mode if eff_pol is not None else "detect_only"
                tactics = sorted(eff_pol.covered_tactics) if eff_pol is not None else []
                enforcing = agent.agent_status == "online" and pol_mode == "block"
                status_map_rev = {"online": "active", "offline": "disconnected"}
                agents_payload.append(
                    {
                        "agent_id": agent.agent_id,
                        "name": agent.name,
                        "agent_status": agent.agent_status,
                        "host": agent.host,
                        "service": agent.service,
                        "cluster": agent.cluster,
                        "version": agent.version,
                        "policy_id": agent.policy_id,
                        "policy_mode": pol_mode,
                        "wazuh_agent_id": agent.wazuh_agent_id,
                        "wazuh_status": status_map_rev.get(agent.agent_status, agent.agent_status),
                        "wazuh_status_code": 0 if agent.agent_status == "online" else 1,
                        "covered_tactics": tactics,
                        "active_response_enforcing": enforcing,
                        "last_keep_alive": agent.last_keep_alive,
                    }
                )
            return {
                "provider": self._provider,
                "policies": policies_payload,
                "agents": agents_payload,
            }


__all__ = [
    "EdrAlertObservation",
    "EdrAlertRecord",
    "EdrObserver",
    "MockEdrControlPlane",
]
