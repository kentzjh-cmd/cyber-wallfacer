"""Multi-provider collector registry mapping ``(layer, provider)`` to read-only collectors."""

from __future__ import annotations

from wallfacer.collectors import BaseCollector, ConnectorSpec
from wallfacer.collectors.baseline import BaselineCollector
from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.edr import EdrCollector
from wallfacer.collectors.nginx import NginxProxyCollector
from wallfacer.collectors.waf import WafCollector
from wallfacer.models import ConnectorMode, ControlLayer


class CollectorRegistry:
    """Two-dimensional registry routing collectors by ``(ControlLayer, provider)`` with wildcard fallback."""

    def __init__(self) -> None:
        self._collectors: dict[tuple[ControlLayer, str], BaseCollector] = {}
        self._specs: dict[tuple[ControlLayer, str], ConnectorSpec] = {}

    def register(
        self,
        layer: ControlLayer,
        provider: str,
        collector: BaseCollector,
        spec: ConnectorSpec | None = None,
    ) -> None:
        """Register a collector implementation and optional catalog specification."""
        key = (layer, provider.strip().lower() or "*")
        self._collectors[key] = collector
        if spec is not None:
            self._specs[key] = spec

    def resolve(self, layer: ControlLayer, provider: str = "*") -> BaseCollector | None:
        """Resolve exact ``(layer, provider)`` collector or fall back to ``(layer, '*')``."""
        norm = provider.strip().lower()
        if norm and (layer, norm) in self._collectors:
            return self._collectors[(layer, norm)]
        return self._collectors.get((layer, "*"))

    def get(
        self,
        layer: ControlLayer,
        default: BaseCollector | None = None,
    ) -> BaseCollector | None:
        """Dict-compatible layer-level lookup resolving the wildcard default collector."""
        collector = self.resolve(layer, "*")
        return collector if collector is not None else default

    def list_specs(self, layer: ControlLayer | None = None) -> list[ConnectorSpec]:
        """Return registered connector catalog metadata sorted by layer and provider."""
        specs = [
            spec
            for (spec_layer, _), spec in self._specs.items()
            if layer is None or spec_layer == layer
        ]
        specs.sort(key=lambda item: (item.layer.value, item.provider))
        return specs


def default_connector_registry() -> CollectorRegistry:
    """Build the default multi-provider ``CollectorRegistry`` across all five security layers."""
    registry = CollectorRegistry()

    code_col = CodeCollector()
    waf_col = WafCollector()
    base_col = BaselineCollector()
    edr_col = EdrCollector()
    cloud_col = CloudCollector()
    nginx_col = NginxProxyCollector()

    registry.register(
        ControlLayer.CODE,
        "*",
        code_col,
        ConnectorSpec(
            layer=ControlLayer.CODE,
            provider="*",
            description="SARIF 2.1.0 + zero-dep Python AST sink/auth/call-graph collector",
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("SAST SARIF JSON report and/or local source repository directories",),
            recommended_options=("service", "repo_paths"),
            produces_node_types=("code_endpoint", "code_sink", "auth_middleware", "vulnerability"),
        ),
    )
    for alias in ("semgrep", "python-ast", "codeql"):
        registry.register(ControlLayer.CODE, alias, code_col)

    registry.register(
        ControlLayer.WAF,
        "*",
        waf_col,
        ConnectorSpec(
            layer=ControlLayer.WAF,
            provider="*",
            description="ModSecurity/Coraza SecRule and cloud WAF JSON policy collector",
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=(".conf/.rules SecRule files or normalized WAF policy JSON snapshots",),
            recommended_options=("service", "scope_path"),
            produces_node_types=("waf_policy", "waf_rule"),
        ),
    )
    for alias in ("coraza", "modsecurity", "aws-waf", "aliyun-waf"):
        registry.register(ControlLayer.WAF, alias, waf_col)

    registry.register(
        ControlLayer.HOST,
        "*",
        base_col,
        ConnectorSpec(
            layer=ControlLayer.HOST,
            provider="*",
            description="Trivy, Microsoft Defender, and Qualys host/container baseline CVE collector",
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("Trivy JSON or normalized host/container baseline JSON snapshots",),
            recommended_options=("service", "host", "image", "network_scope"),
            produces_node_types=("container", "host", "baseline_control", "vulnerability"),
        ),
    )
    for alias in ("trivy", "defender", "qualys"):
        registry.register(ControlLayer.HOST, alias, base_col)

    registry.register(
        ControlLayer.EDR,
        "*",
        edr_col,
        ConnectorSpec(
            layer=ControlLayer.EDR,
            provider="*",
            description="EDR agent online coverage and enforcement policy (block vs detect_only) collector",
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("EDR agent & policy snapshot JSON",),
            recommended_options=("host", "service", "cluster"),
            produces_node_types=("edr_agent", "edr_policy"),
        ),
    )
    for alias in ("crowdstrike", "defender-edr", "aliyun-sas", "falco"):
        registry.register(ControlLayer.EDR, alias, edr_col)

    registry.register(
        ControlLayer.CLOUD,
        "*",
        cloud_col,
        ConnectorSpec(
            layer=ControlLayer.CLOUD,
            provider="*",
            description="Multi-cloud normalized JSON, Terraform state/plan JSON, and Kubernetes YAML collector",
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("Cloud topology JSON, terraform show -json, or Kubernetes Ingress/Deployment YAML",),
            required_permissions=("Read-only SecurityAudit / Describe* / K8s get (for snapshot export)",),
            recommended_options=("network_scope", "cluster", "crown_jewel_ids"),
            produces_node_types=(
                "network_entry",
                "ingress_route",
                "container",
                "host",
                "cloud_resource",
                "iam_role",
                "crown_jewel",
            ),
        ),
    )
    for alias in ("json", "terraform", "k8s", "kubernetes", "aws", "aliyun", "gcp"):
        registry.register(ControlLayer.CLOUD, alias, cloud_col)

    registry.register(
        ControlLayer.CLOUD,
        "nginx",
        nginx_col,
        ConnectorSpec(
            layer=ControlLayer.CLOUD,
            provider="nginx",
            description="Self-hosted VM/host Nginx reverse-proxy & upstream topology collector",
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("nginx.conf / conf.d/*.conf with server/location/upstream/proxy_pass blocks",),
            recommended_options=("host_id", "host", "service", "network_scope", "waf_policy_id", "network_entry_id"),
            produces_node_types=("ingress_route",),
        ),
    )
    registry.register(ControlLayer.CLOUD, "nginx-proxy", nginx_col)
    registry.register(ControlLayer.WAF, "nginx", nginx_col)

    return registry


def default_collector_registry() -> dict[ControlLayer, BaseCollector]:
    """Return the backward-compatible five-layer default collector dictionary."""
    reg = default_connector_registry()
    layers = (
        ControlLayer.CODE,
        ControlLayer.WAF,
        ControlLayer.HOST,
        ControlLayer.EDR,
        ControlLayer.CLOUD,
    )
    return {
        layer: collector
        for layer in layers
        if (collector := reg.resolve(layer, "*")) is not None
    }


__all__ = [
    "CollectorRegistry",
    "default_collector_registry",
    "default_connector_registry",
]
