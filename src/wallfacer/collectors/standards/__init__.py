"""Open-standard read-only input adapters (N7 funnel)."""

from __future__ import annotations

from wallfacer.collectors.standards.cyclonedx import (
    CycloneDxCollector,
    parse_cyclonedx_data,
)
from wallfacer.collectors.standards.sarif import SarifCollector, parse_sarif_data

__all__ = [
    "CycloneDxCollector",
    "SarifCollector",
    "parse_cyclonedx_data",
    "parse_sarif_data",
]
