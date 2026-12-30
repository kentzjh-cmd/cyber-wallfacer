"""Multi-provider collector registry mapping ``(layer, provider)`` to read-only collectors."""

from __future__ import annotations

import importlib.metadata
import logging
import re
from typing import Any

from wallfacer.collectors import BaseCollector, ConnectorSpec
from wallfacer.collectors.baseline import BaselineCollector
from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.edr import EdrCollector
from wallfacer.collectors.nginx import NginxProxyCollector
from wallfacer.collectors.standards.cyclonedx import CycloneDxCollector
from wallfacer.collectors.standards.gateway_ir import GatewayIrCollector
from wallfacer.collectors.standards.iac_ir import EvaluatedIacCollector
from wallfacer.collectors.standards.ocsf import OcsfCollector
from wallfacer.collectors.standards.sarif import SarifCollector
from wallfacer.collectors.waf import WafCollector
from wallfacer.models import ConnectorMode, ControlLayer

PLUGIN_ENTRY_POINT_GROUP = "wallfacer.collectors"
_LOGGER = logging.getLogger(__name__)
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_PLAINTEXT_SECRET_RE = re.compile(
    r"(?i)(?:\bbearer\s+\S+|\bbasic\s+\S+|\bsk-[a-z0-9_-]{8,}|\bghp_[a-z0-9]{10,}"
    r"|\bakia[0-9a-z]{12,}|\b(?:password|secret|api_?key|token)\s*[:=]\s*['\"]?[^\s'\"$]{4,})"
)
_ALLOWED_PLUGIN_MODES: frozenset[ConnectorMode] = frozenset(
    {ConnectorMode.OFFLINE_SNAPSHOT, ConnectorMode.ONLINE_READONLY}
)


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

    def has_key(self, layer: ControlLayer, provider: str) -> bool:
        """Return True when ``(layer, provider)`` is already explicitly registered."""
        key = (layer, provider.strip().lower() or "*")
        return key in self._collectors

    def list_specs(self, layer: ControlLayer | None = None) -> list[ConnectorSpec]:
        """Return registered connector catalog metadata sorted by layer and provider."""
        specs = [
            spec
            for (spec_layer, _), spec in self._specs.items()
            if layer is None or spec_layer == layer
        ]
        specs.sort(key=lambda item: (item.layer.value, item.provider))
        return specs


def _unpack_plugin_target(loaded: Any) -> tuple[Any, Any] | None:
    if isinstance(loaded, tuple) and len(loaded) == 2:
        return loaded[0], loaded[1]
    if hasattr(loaded, "collector") and hasattr(loaded, "spec"):
        return loaded.collector, loaded.spec
    if hasattr(loaded, "connector_spec"):
        return loaded, loaded.connector_spec
    return None


def _validate_plugin_spec(
    registry: CollectorRegistry,
    collector: Any,
    spec: Any,
    plugin_name: str,
) -> tuple[bool, str]:
    if not isinstance(spec, ConnectorSpec):
        return False, f"plugin {plugin_name!r} must declare a ConnectorSpec"
    if not isinstance(spec.layer, ControlLayer):
        return False, f"plugin {plugin_name!r} has invalid ControlLayer: {spec.layer!r}"
    norm_provider = spec.provider.strip().lower()
    if not norm_provider or norm_provider == "*":
        return False, f"plugin {plugin_name!r} cannot register wildcard or empty provider"
    if not spec.supported_modes or not all(
        isinstance(m, ConnectorMode) and m in _ALLOWED_PLUGIN_MODES for m in spec.supported_modes
    ):
        return False, f"plugin {plugin_name!r} must declare read-only ConnectorMode values"
    if not callable(getattr(collector, "health_check", None)) or not callable(
        getattr(collector, "collect", None)
    ):
        return False, f"plugin {plugin_name!r} collector must implement health_check() and collect()"
    if registry.has_key(spec.layer, norm_provider):
        return False, (
            f"plugin {plugin_name!r} cannot override built-in provider "
            f"({spec.layer.value}, {norm_provider})"
        )
    for alias in spec.aliases:
        norm_alias = str(alias).strip().lower()
        if not norm_alias or norm_alias == "*" or registry.has_key(spec.layer, norm_alias):
            return False, (
                f"plugin {plugin_name!r} cannot register wildcard or override built-in alias "
                f"({spec.layer.value}, {norm_alias})"
            )
    env_keys = getattr(collector, "secret_env_keys", ()) or ()
    for env_key in env_keys:
        if not isinstance(env_key, str) or not _ENV_KEY_RE.match(env_key):
            return False, f"plugin {plugin_name!r} has invalid secret_env_keys entry: {env_key!r}"
    text_fields = [
        spec.description,
        *spec.expected_inputs,
        *spec.required_permissions,
        *spec.recommended_options,
        *spec.produces_node_types,
    ]
    for text in text_fields:
        if isinstance(text, str) and _PLAINTEXT_SECRET_RE.search(text):
            return False, f"plugin {plugin_name!r} rejected: plaintext credential detected in spec"
    return True, ""


def _load_collector_plugins(registry: CollectorRegistry) -> None:
    try:
        eps = importlib.metadata.entry_points(group=PLUGIN_ENTRY_POINT_GROUP)
    except Exception as exc:  # noqa: BLE001
        _LOGGER.warning("Failed to query %s entry points: %s", PLUGIN_ENTRY_POINT_GROUP, exc)
        return
    for ep in eps:
        try:
            loaded = ep.load()
            target = loaded() if callable(loaded) and not hasattr(loaded, "collect") else loaded
            unpacked = _unpack_plugin_target(target)
            if unpacked is None:
                _LOGGER.warning(
                    "Rejected collector plugin %r: expected (collector, ConnectorSpec)", ep.name
                )
                continue
            collector, spec = unpacked
            ok, reason = _validate_plugin_spec(registry, collector, spec, ep.name)
            if not ok:
                _LOGGER.warning("Rejected collector plugin: %s", reason)
                continue
            norm_provider = spec.provider.strip().lower()
            registry.register(spec.layer, norm_provider, collector, spec)
            for alias in spec.aliases:
                registry.register(spec.layer, str(alias).strip().lower(), collector)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("Failed to load collector plugin %r: %s", getattr(ep, "name", ep), exc)


def default_connector_registry(*, load_plugins: bool = True) -> CollectorRegistry:
    """Build the default multi-provider ``CollectorRegistry`` across all five security layers."""
    registry = CollectorRegistry()

    code_col = CodeCollector()
    sarif_col = SarifCollector()
    cyclonedx_col = CycloneDxCollector()
    ocsf_col = OcsfCollector()
    waf_col = WafCollector()
    gateway_ir_col = GatewayIrCollector()
    base_col = BaselineCollector()
    edr_col = EdrCollector()
    cloud_col = CloudCollector()
    iac_ir_col = EvaluatedIacCollector()
    nginx_col = NginxProxyCollector()

    code_aliases = ("semgrep", "python-ast", "codeql")
    registry.register(
        ControlLayer.CODE,
        "*",
        code_col,
        ConnectorSpec(
            layer=ControlLayer.CODE,
            provider="*",
            description="SARIF 2.1.0 ingestion + Python route/auth/call-graph structure analysis",
            aliases=code_aliases,
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("SAST SARIF JSON report (Semgrep / CodeQL / any SARIF producer) and/or local source repository directories",),
            recommended_options=("service", "repo_paths"),
            produces_node_types=("code_endpoint", "code_sink", "auth_middleware", "vulnerability"),
        ),
    )
    for alias in code_aliases:
        registry.register(ControlLayer.CODE, alias, code_col)

    registry.register(
        ControlLayer.CODE,
        "sarif",
        sarif_col,
        ConnectorSpec(
            layer=ControlLayer.CODE,
            provider="sarif",
            description="Multi-vendor SARIF 2.1.0 ingestion (CodeQL, Semgrep, Snyk Code, Defender DevOps)",
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("SARIF 2.1.0 .sarif/.json report files",),
            recommended_options=("service", "repo_paths"),
            produces_node_types=("code_sink", "vulnerability"),
        ),
    )

    waf_aliases = ("coraza", "modsecurity", "aws-waf", "aliyun-waf")
    registry.register(
        ControlLayer.WAF,
        "*",
        waf_col,
        ConnectorSpec(
            layer=ControlLayer.WAF,
            provider="*",
            description="ModSecurity/Coraza SecRule and cloud WAF JSON policy collector",
            aliases=waf_aliases,
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=(".conf/.rules SecRule files or normalized WAF policy JSON snapshots",),
            recommended_options=("service", "scope_path"),
            produces_node_types=("waf_policy", "waf_rule"),
        ),
    )
    for alias in waf_aliases:
        registry.register(ControlLayer.WAF, alias, waf_col)

    gw_desc = "Universal Gateway and Policy IR (IngressRoute / HTTPRoute / WAF rule exports)"
    for gw_layer in (ControlLayer.CLOUD, ControlLayer.WAF):
        registry.register(
            gw_layer,
            "gateway_ir",
            gateway_ir_col,
            ConnectorSpec(
                layer=gw_layer,
                provider="gateway_ir",
                description=gw_desc,
                supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
                expected_inputs=("gateway_ir JSON/YAML, K8s Ingress/HTTPRoute, or WAF rule export JSON",),
                recommended_options=("service", "scope_path", "policy_id", "network_scope"),
                produces_node_types=("ingress_route", "waf_policy", "waf_rule"),
            ),
        )

    registry.register(
        ControlLayer.WAF,
        "safeline",
        waf_col,
        ConnectorSpec(
            layer=ControlLayer.WAF,
            provider="safeline",
            description=(
                "SafeLine CE (雷池) console adapter: protection apps, rule library and "
                "attack events exported into WAF policy snapshots"
            ),
            aliases=("safeline-ce", "chaitin"),
            supported_modes=(
                ConnectorMode.ONLINE_READONLY,
                ConnectorMode.OFFLINE_SNAPSHOT,
            ),
            expected_inputs=("SafeLine console base URL and read-only console credentials",),
            required_permissions=("SafeLine console read access (protection apps and events)",),
            recommended_options=("api_base_url", "username", "policy_id"),
            produces_node_types=("waf_policy", "waf_rule"),
        ),
    )
    for alias in ("safeline-ce", "chaitin"):
        registry.register(ControlLayer.WAF, alias, waf_col)

    host_aliases = ("trivy", "defender", "qualys")
    registry.register(
        ControlLayer.HOST,
        "*",
        base_col,
        ConnectorSpec(
            layer=ControlLayer.HOST,
            provider="*",
            description="Trivy, Microsoft Defender, and Qualys host/container baseline CVE collector",
            aliases=host_aliases,
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("Trivy JSON or normalized host/container baseline JSON snapshots",),
            recommended_options=("service", "host", "image", "network_scope"),
            produces_node_types=("container", "host", "baseline_control", "vulnerability"),
        ),
    )
    for alias in host_aliases:
        registry.register(ControlLayer.HOST, alias, base_col)

    cdx_desc = "CycloneDX 1.5+ SBOM and VEX ingestion (components[].purl + vulnerabilities[].analysis)"
    for cdx_layer in (ControlLayer.HOST, ControlLayer.CODE):
        registry.register(
            cdx_layer,
            "cyclonedx",
            cyclonedx_col,
            ConnectorSpec(
                layer=cdx_layer,
                provider="cyclonedx",
                description=cdx_desc,
                supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
                expected_inputs=("CycloneDX 1.5+ JSON SBOM/VEX export",),
                recommended_options=("service", "host", "image", "network_scope"),
                produces_node_types=("container", "host", "vulnerability"),
            ),
        )

    ocsf_desc = "OCSF 2002 (Vulnerability) and 2003 (Compliance) JSON/JSONL ingestion"
    for ocsf_layer in (ControlLayer.HOST, ControlLayer.CLOUD, ControlLayer.EDR):
        registry.register(
            ocsf_layer,
            "ocsf",
            ocsf_col,
            ConnectorSpec(
                layer=ocsf_layer,
                provider="ocsf",
                description=ocsf_desc,
                supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
                expected_inputs=("OCSF 2002/2003 JSON, JSON array, or JSONL event exports",),
                recommended_options=("service", "host", "image", "network_scope"),
                produces_node_types=("host", "container", "cloud_resource", "vulnerability", "baseline_control"),
            ),
        )

    edr_aliases = ("crowdstrike", "defender-edr", "aliyun-sas", "falco")
    registry.register(
        ControlLayer.EDR,
        "*",
        edr_col,
        ConnectorSpec(
            layer=ControlLayer.EDR,
            provider="*",
            description="EDR agent online coverage and enforcement policy (block vs detect_only) collector",
            aliases=edr_aliases,
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("EDR agent & policy snapshot JSON",),
            recommended_options=("host", "service", "cluster"),
            produces_node_types=("edr_agent", "edr_policy"),
        ),
    )
    for alias in edr_aliases:
        registry.register(ControlLayer.EDR, alias, edr_col)

    registry.register(
        ControlLayer.EDR,
        "wazuh",
        edr_col,
        ConnectorSpec(
            layer=ControlLayer.EDR,
            provider="wazuh",
            description=(
                "Wazuh manager adapter: agent inventory, monitoring coverage and "
                "active-response enforcement mode exported into EDR snapshots"
            ),
            aliases=("wazuh-manager", "oss-edr"),
            supported_modes=(
                ConnectorMode.ONLINE_READONLY,
                ConnectorMode.OFFLINE_SNAPSHOT,
            ),
            expected_inputs=("Wazuh manager API base URL and read-only API credentials",),
            required_permissions=("Wazuh API read access (agents, configuration, rules)",),
            recommended_options=("api_base_url", "username", "policy_id"),
            produces_node_types=("edr_agent", "edr_policy"),
        ),
    )
    for alias in ("wazuh-manager", "oss-edr"):
        registry.register(ControlLayer.EDR, alias, edr_col)

    # N4-1: k8s / kubernetes / aws / aws_iam are registered as their own specs
    # (online_readonly capable) below, so they are no longer wildcard aliases.
    cloud_aliases = ("json", "terraform", "aliyun", "gcp")
    registry.register(
        ControlLayer.CLOUD,
        "*",
        cloud_col,
        ConnectorSpec(
            layer=ControlLayer.CLOUD,
            provider="*",
            description="Multi-cloud normalized JSON, Terraform state/plan JSON, and Kubernetes YAML collector",
            aliases=cloud_aliases,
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
    for alias in cloud_aliases:
        registry.register(ControlLayer.CLOUD, alias, cloud_col)

    registry.register(
        ControlLayer.CLOUD,
        "iac_ir",
        iac_ir_col,
        ConnectorSpec(
            layer=ControlLayer.CLOUD,
            provider="iac_ir",
            description="Evaluated IaC IR (terraform show -json, terraform.tfstate v4+, rendered K8s YAML)",
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("terraform show -json, terraform.tfstate (>=v4), or helm/kustomize rendered K8s YAML",),
            recommended_options=("network_scope", "crown_jewel_ids"),
            produces_node_types=("network_entry", "ingress_route", "container", "cloud_resource", "iam_role", "crown_jewel"),
        ),
    )

    # N4-1: online read-only cloud/K8s connectors.  The same CloudCollector
    # consumes the snapshot the live adapter writes, so the online and offline
    # paths produce identical graph nodes.
    registry.register(
        ControlLayer.CLOUD,
        "k8s",
        cloud_col,
        ConnectorSpec(
            layer=ControlLayer.CLOUD,
            provider="k8s",
            description=(
                "Read-only Kubernetes API server adapter (GET only): namespaces, "
                "deployments, pods, service accounts, RBAC roles/bindings, "
                "NetworkPolicies, and Ingresses exported into a K8s snapshot"
            ),
            aliases=("kubernetes",),
            supported_modes=(ConnectorMode.ONLINE_READONLY, ConnectorMode.OFFLINE_SNAPSHOT),
            expected_inputs=("Kubernetes API base URL and a bearer token env-var name",),
            required_permissions=("Kubernetes API get/list (read-only)",),
            recommended_options=("api_base_url", "token_env", "cluster", "network_scope"),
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
    registry.register(ControlLayer.CLOUD, "kubernetes", cloud_col)
    registry.register(
        ControlLayer.CLOUD,
        "aws-iam",
        cloud_col,
        ConnectorSpec(
            layer=ControlLayer.CLOUD,
            provider="aws-iam",
            description=(
                "Read-only AWS IAM adapter (List*/Get* only): list-roles snapshot "
                "consumed by the same collector as an offline IAM export"
            ),
            aliases=("aws_iam", "aws"),
            supported_modes=(ConnectorMode.ONLINE_READONLY, ConnectorMode.OFFLINE_SNAPSHOT),
            expected_inputs=("AWS IAM endpoint and credential env-var names",),
            required_permissions=("IAM ReadOnlyAccess / List*/Get*",),
            recommended_options=("api_base_url", "network_scope"),
            produces_node_types=("iam_role", "crown_jewel"),
        ),
    )
    for alias in ("aws_iam", "aws"):
        registry.register(ControlLayer.CLOUD, alias, cloud_col)

    nginx_aliases = ("nginx-proxy",)
    registry.register(
        ControlLayer.CLOUD,
        "nginx",
        nginx_col,
        ConnectorSpec(
            layer=ControlLayer.CLOUD,
            provider="nginx",
            description="Self-hosted VM/host Nginx reverse-proxy & upstream topology collector",
            aliases=nginx_aliases,
            supported_modes=(ConnectorMode.OFFLINE_SNAPSHOT,),
            expected_inputs=("nginx.conf / conf.d/*.conf with server/location/upstream/proxy_pass blocks",),
            recommended_options=("host_id", "host", "service", "network_scope", "waf_policy_id", "network_entry_id"),
            produces_node_types=("ingress_route",),
        ),
    )
    for alias in nginx_aliases:
        registry.register(ControlLayer.CLOUD, alias, nginx_col)

    if load_plugins:
        _load_collector_plugins(registry)

    return registry


def default_collector_registry(*, load_plugins: bool = True) -> dict[ControlLayer, BaseCollector]:
    """Return the backward-compatible five-layer default collector dictionary."""
    reg = default_connector_registry(load_plugins=load_plugins)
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
    "PLUGIN_ENTRY_POINT_GROUP",
    "CollectorRegistry",
    "default_collector_registry",
    "default_connector_registry",
]
