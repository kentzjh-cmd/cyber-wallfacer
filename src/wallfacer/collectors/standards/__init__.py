"""Open-standard read-only input adapters (N7 funnel)."""

from __future__ import annotations

from wallfacer.collectors.standards.sarif import SarifCollector, parse_sarif_data

__all__ = [
    "SarifCollector",
    "parse_sarif_data",
]
