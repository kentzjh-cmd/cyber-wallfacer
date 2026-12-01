"""Collector registry mapping security control layers to read-only collectors."""

from __future__ import annotations

from wallfacer.collectors import BaseCollector
from wallfacer.collectors.baseline import BaselineCollector
from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.edr import EdrCollector
from wallfacer.collectors.waf import WafCollector
from wallfacer.models import ControlLayer


def default_collector_registry() -> dict[ControlLayer, BaseCollector]:
    """Return the standard five-layer read-only collector mapping."""
    return {
        ControlLayer.CODE: CodeCollector(),
        ControlLayer.WAF: WafCollector(),
        ControlLayer.HOST: BaselineCollector(),
        ControlLayer.EDR: EdrCollector(),
        ControlLayer.CLOUD: CloudCollector(),
    }


__all__ = ["default_collector_registry"]
