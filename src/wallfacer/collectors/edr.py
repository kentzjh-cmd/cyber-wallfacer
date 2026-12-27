"""EDR coverage, runtime policy mode (block vs detect_only), and alert collector."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
from wallfacer.collectors._io import (
    is_loopback_or_unspecified_host,
    iter_confined_files,
    read_bounded_text,
)
from wallfacer.models import (
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)

_log = logging.getLogger(__name__)
_LOOPBACK_ATTR_KEYS = frozenset({"ip", "address", "private_ip", "hostname"})


def _machine_identity(reported_host: str, agent_name: str) -> str:
    """Return the machine identity of an EDR agent.

    An agent that reaches its manager through an SSH reverse tunnel reports the
    tunnel endpoint (127.0.0.1) instead of the monitored machine. A loopback
    address therefore identifies the transport, not the host, and every
    tunneled agent would look like the very same machine - the EDR layer would
    then attribute one range host's agent to another one. The name the manager
    registered for the agent is the machine identity in that case, so it is
    used instead and the reported address is preserved as evidence.
    """
    host = str(reported_host or "").strip()
    if not host:
        return ""
    if not is_loopback_or_unspecified_host(host):
        return host
    return str(agent_name or "").strip()


class EdrCollector:
    """Read-only collector for EDR agent coverage and policy enforcement snapshots."""

    layer: ControlLayer = ControlLayer.EDR

    # Fields that are mapped explicitly; every other key of a policy or agent
    # entry is preserved verbatim as extra node attributes so live adapters can
    # carry additional runtime telemetry (detection coverage, keep-alive, ...).
    _KNOWN_POLICY_KEYS = frozenset({"policy_id", "name", "policy_mode", "covered_tactics"})
    _KNOWN_AGENT_KEYS = frozenset(
        {
            "agent_id",
            "name",
            "agent_status",
            "host",
            "service",
            "cluster",
            "version",
            "policy_id",
            "policy_mode",
        }
    )

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        """Verify EDR snapshot file or directory exists."""
        loc = Path(config.location) if config.location else None
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"EDR snapshot readable at {loc}",
                mode=config.mode,
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"EDR snapshot not found: {config.location!r}",
            mode=config.mode,
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Normalize EDR agents and policies into ``EDR_AGENT`` and ``EDR_POLICY`` nodes."""
        loc = Path(config.location)
        files = iter_confined_files(loc, ("*.json",))
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []

        for file_path in files:
            raw_text = read_bounded_text(file_path)
            if raw_text is None:
                continue
            try:
                data = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                _log.warning("Skipping invalid EDR JSON snapshot %s: %s", file_path, exc)
                continue
            if not isinstance(data, dict):
                continue
            provider = str(data.get("provider", config.provider))

            policies_by_id: dict[str, SecurityNode] = {}
            raw_policies = data.get("policies", [])
            for pol in raw_policies if isinstance(raw_policies, list) else ():
                if not isinstance(pol, dict) or not pol.get("policy_id"):
                    continue
                pol_id = str(pol["policy_id"])
                pol_attrs: dict[str, Any] = {
                    "policy_id": pol_id,
                    "policy_mode": str(pol.get("policy_mode", "detect_only")),
                    "covered_tactics": list(pol.get("covered_tactics", [])),
                    "provider": provider,
                }
                for extra_key, extra_value in pol.items():
                    if extra_key not in self._KNOWN_POLICY_KEYS:
                        pol_attrs[extra_key] = extra_value
                for opt_key in ("network_scope", "service", "host", "cluster"):
                    if config.options.get(opt_key) and not pol_attrs.get(opt_key):
                        pol_attrs[opt_key] = str(config.options[opt_key])
                pol_node = SecurityNode(
                    node_id=pol_id,
                    node_type=NodeType.EDR_POLICY,
                    layer=ControlLayer.EDR,
                    name=str(pol.get("name") or pol_id),
                    attributes=pol_attrs,
                    project_id=project_id,
                )
                policies_by_id[pol_id] = pol_node
                nodes.append(pol_node)

            raw_agents = data.get("agents", [])
            for agent in raw_agents if isinstance(raw_agents, list) else ():
                if not isinstance(agent, dict) or not agent.get("agent_id"):
                    continue
                agent_id = str(agent["agent_id"])
                reported_host = str(agent.get("host") or "")
                machine_identity = _machine_identity(
                    reported_host, str(agent.get("name") or "")
                )
                agent_attrs: dict[str, Any] = {
                    "agent_id": agent_id,
                    "agent_status": str(agent.get("agent_status", "online")),
                    "host": machine_identity or str(config.options.get("host") or ""),
                    "service": str(agent.get("service") or config.options.get("service") or ""),
                    "cluster": str(agent.get("cluster") or config.options.get("cluster") or ""),
                    "version": str(agent.get("version", "")),
                    "provider": provider,
                }
                if "policy_mode" in agent and str(agent["policy_mode"]).strip():
                    agent_attrs["policy_mode"] = str(agent["policy_mode"])
                if reported_host and reported_host != agent_attrs["host"]:
                    agent_attrs["reported_host"] = reported_host
                for extra_key, extra_value in agent.items():
                    if extra_key in self._KNOWN_AGENT_KEYS:
                        continue
                    if (
                        extra_key in _LOOPBACK_ATTR_KEYS
                        and isinstance(extra_value, str)
                        and is_loopback_or_unspecified_host(extra_value)
                    ):
                        continue
                    agent_attrs[extra_key] = extra_value
                if config.options.get("network_scope") and not agent_attrs.get("network_scope"):
                    agent_attrs["network_scope"] = str(config.options["network_scope"])
                for opt_key in ("service", "host", "cluster"):
                    if config.options.get(opt_key) and not agent_attrs.get(opt_key):
                        agent_attrs[opt_key] = str(config.options[opt_key])
                agent_node = SecurityNode(
                    node_id=agent_id,
                    node_type=NodeType.EDR_AGENT,
                    layer=ControlLayer.EDR,
                    name=str(agent.get("name") or agent_id),
                    attributes=agent_attrs,
                    project_id=project_id,
                )
                nodes.append(agent_node)

                pol_id = str(agent.get("policy_id") or "")
                if pol_id:
                    if pol_id not in policies_by_id and "policy_mode" in agent:
                        implicit_attrs: dict[str, Any] = {
                            "policy_id": pol_id,
                            "policy_mode": str(agent["policy_mode"]),
                            "provider": provider,
                        }
                        for extra_key, extra_value in agent.items():
                            if extra_key not in self._KNOWN_AGENT_KEYS:
                                implicit_attrs.setdefault(extra_key, extra_value)
                        pol_node = SecurityNode(
                            node_id=pol_id,
                            node_type=NodeType.EDR_POLICY,
                            layer=ControlLayer.EDR,
                            name=pol_id,
                            attributes=implicit_attrs,
                            project_id=project_id,
                        )
                        policies_by_id[pol_id] = pol_node
                        nodes.append(pol_node)

                    mode = (
                        policies_by_id[pol_id].attributes.get("policy_mode", "unknown")
                        if pol_id in policies_by_id
                        else "unknown"
                    )
                    edges.append(
                        SecurityEdge(
                            source_id=agent_id,
                            target_id=pol_id,
                            relation=RelationType.DETECTED_BY,
                            evidence=(
                                Evidence(
                                    source=f"edr:{provider}",
                                    location=f"{file_path.name}:{agent_id}",
                                    summary=f"Agent {agent_id} ({agent.get('agent_status', 'online')}) -> policy {pol_id} ({mode})",
                                ),
                            ),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
        return nodes, edges


__all__ = ["EdrCollector"]
