"""Read-only dual-mode collectors for code, cloud, baseline (Defender/Qualys/Trivy), EDR, and WAF."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    SecurityEdge,
    SecurityNode,
)


@dataclass(frozen=True, slots=True)
class CollectorHealth:
    """Outcome of a non-intrusive connectivity or snapshot validation check."""

    source_id: str
    ok: bool
    message: str
    mode: ConnectorMode


@dataclass(frozen=True, slots=True)
class ConnectorSpec:
    """Catalog metadata describing a collector's supported modes, inputs, and output entities."""

    layer: ControlLayer
    provider: str
    description: str
    aliases: tuple[str, ...] = ()
    supported_modes: tuple[ConnectorMode, ...] = (ConnectorMode.OFFLINE_SNAPSHOT,)
    expected_inputs: tuple[str, ...] = ()
    required_permissions: tuple[str, ...] = ()
    recommended_options: tuple[str, ...] = ()
    produces_node_types: tuple[str, ...] = ()


class BaseCollector(Protocol):
    """Contract for read-only telemetry, baseline, and configuration collectors."""

    layer: ControlLayer

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        """Verify read-only API reachability or offline snapshot readability."""
        ...

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Collect normalized nodes and edges without mutating target environments."""
        ...


from wallfacer.collectors.baseline import BaselineCollector  # noqa: E402
from wallfacer.collectors.cloud import CloudCollector  # noqa: E402
from wallfacer.collectors.code import CodeCollector  # noqa: E402
from wallfacer.collectors.edr import EdrCollector  # noqa: E402
from wallfacer.collectors.nginx import NginxProxyCollector  # noqa: E402
from wallfacer.collectors.registry import (  # noqa: E402
    CollectorRegistry,
    default_collector_registry,
    default_connector_registry,
)
from wallfacer.collectors.waf import WafCollector  # noqa: E402

__all__ = [
    "BaseCollector",
    "BaselineCollector",
    "CloudCollector",
    "CodeCollector",
    "CollectorHealth",
    "CollectorRegistry",
    "ConnectorSpec",
    "EdrCollector",
    "NginxProxyCollector",
    "WafCollector",
    "default_collector_registry",
    "default_connector_registry",
]
