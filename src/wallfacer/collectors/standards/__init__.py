"""Open-standard read-only input adapters (N7 funnel)."""

from __future__ import annotations

from wallfacer.collectors.standards.cyclonedx import (
    CycloneDxCollector,
    parse_cyclonedx_data,
)
from wallfacer.collectors.standards.gateway_ir import (
    GatewayIrCollector,
    IngressRouteIR,
    PolicyRuleIR,
)
from wallfacer.collectors.standards.iac_ir import EvaluatedIacCollector
from wallfacer.collectors.standards.ocsf import OcsfCollector, parse_ocsf_events
from wallfacer.collectors.standards.sarif import SarifCollector, parse_sarif_data

__all__ = [
    "CycloneDxCollector",
    "EvaluatedIacCollector",
    "GatewayIrCollector",
    "IngressRouteIR",
    "OcsfCollector",
    "PolicyRuleIR",
    "SarifCollector",
    "parse_cyclonedx_data",
    "parse_ocsf_events",
    "parse_sarif_data",
]
