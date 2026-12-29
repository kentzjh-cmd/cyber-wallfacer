"""Minimal read-only offline collector plugin example for Cyber Wallfacer."""

from __future__ import annotations

import json
from pathlib import Path

from wallfacer.collectors import CollectorHealth, ConnectorSpec
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    SecurityEdge,
    SecurityNode,
)


class SampleOfflineCollector:
    """Example plugin normalizing a simple JSON asset inventory into ``CLOUD_RESOURCE`` nodes."""

    layer: ControlLayer = ControlLayer.CLOUD
    secret_env_keys: tuple[str, ...] = ("SAMPLE_ADAPTER_TOKEN",)

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        loc = Path(config.location) if config.location else None
        ok = loc is not None and loc.is_file()
        msg = f"Sample JSON readable at {loc}" if ok else f"Missing sample file: {config.location!r}"
        return CollectorHealth(
            source_id=config.source_id,
            ok=ok,
            message=msg,
            mode=ConnectorMode(config.mode),
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        raw = json.loads(Path(config.location).read_text(encoding="utf-8"))
        nodes: list[SecurityNode] = []
        for item in raw.get("assets", []):
            asset_id = str(item["id"])
            nodes.append(
                SecurityNode(
                    node_id=f"sample:{asset_id}",
                    node_type=NodeType.CLOUD_RESOURCE,
                    layer=ControlLayer.CLOUD,
                    name=str(item.get("name") or asset_id),
                    attributes={"resource_id": asset_id, "provider": "sample-offline"},
                    project_id=project_id,
                )
            )
        return nodes, []


def register() -> tuple[SampleOfflineCollector, ConnectorSpec]:
    """Entry-point factory returning ``(collector, ConnectorSpec)``."""
    spec = ConnectorSpec(
        layer=ControlLayer.CLOUD,
        provider="sample-offline",
        description="Example read-only offline JSON asset inventory plugin",
        supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
        expected_inputs=("JSON file containing an assets[] array",),
        recommended_options=("network_scope",),
        produces_node_types=("cloud_resource",),
    )
    return SampleOfflineCollector(), spec
