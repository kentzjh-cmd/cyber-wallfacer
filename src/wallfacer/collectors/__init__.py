"""Read-only collectors for code/SAST, hosts, cloud/IaC configs, and WAF rules."""

from __future__ import annotations

from typing import Protocol

from wallfacer.models import ControlLayer, SecurityEdge, SecurityNode


class BaseCollector(Protocol):
    """Contract for read-only telemetry and configuration collectors."""

    layer: ControlLayer

    def collect(self) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Collect normalized nodes and edges without mutating target environments."""
        ...
