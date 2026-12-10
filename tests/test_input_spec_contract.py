"""Contract tests verifying docs/INPUT_SPEC.md matches actual Phase 1 parser, aligner, and gate semantics."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors import default_connector_registry
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ConnectorStatus,
    ControlLayer,
    GateVerdict,
    NodeType,
    RelationType,
    VulnType,
)
from wallfacer.workspace import LocalWorkspaceManager

REPO_ROOT = Path(__file__).resolve().parent.parent
INPUT_SPEC_PATH = REPO_ROOT / "docs" / "INPUT_SPEC.md"


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_json(path: Path, payload: object) -> None:
    _write_text(path, json.dumps(payload, indent=2) + "\n")


def _make_sarif(
    uri: str,
    line: int,
    *,
    vuln_type: str = "SQLi",
    cwe: str = "CWE-89",
    service: str = "orders-api",
) -> dict[str, object]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.formatted-sql-query",
                                "properties": {"cwe": [cwe]},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.formatted-sql-query",
                        "message": {"text": "String-formatted SQL query passed to cursor.execute()"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": line},
                                }
                            }
                        ],
                        "properties": {
                            "node_id": "sink-orders-sqli",
                            "sink_name": "cursor.execute",
                            "vuln_type": vuln_type,
                            "service": service,
                        },
                    }
                ],
            }
        ],
    }


def _seed_minimal_app(repo_dir: Path) -> None:
    _write_text(
        repo_dir / "app.py",
        "\n".join(
            [
                "class Router:",
                "    def get(self, path):",
                "        return lambda fn: fn",
                "",
                "app = Router()",
                "",
                "@app.get('/api/v1/orders/export')",
                "def export_orders(order_id, cursor):",
                "    query = f\"SELECT * FROM orders WHERE id = '{order_id}'\"",
                "    return cursor.execute(query)",
                "",
            ]
        ),
    )


class TestInputSpecDocumentationParity(unittest.TestCase):
    """Ensure every enum and connector identifier documented in docs/INPUT_SPEC.md stays in sync."""

    def test_enums_and_connector_providers_are_documented(self) -> None:
        doc = INPUT_SPEC_PATH.read_text(encoding="utf-8")
        for enum_cls in (ControlLayer, ConnectorMode, ConnectorStatus, VulnType, RelationType):
            for member in enum_cls:
                with self.subTest(enum=enum_cls.__name__, value=member.value):
                    self.assertIn(member.value, doc)

        # Asymmetric mode/status tokens explicitly warned about in INPUT_SPEC.md
        for token in ("detection_only", "detect_only", "passed", "failed", "self_hosted_proxy"):
            with self.subTest(token=token):
                self.assertIn(token, doc)

        # Every registered ConnectorSpec provider and alias is listed in the spec
        for spec in default_connector_registry().list_specs():
            with self.subTest(layer=spec.layer.value, provider=spec.provider):
                self.assertIn(spec.provider, doc)
            for alias in spec.aliases:
                with self.subTest(layer=spec.layer.value, alias=alias):
                    self.assertIn(alias, doc)


class TestInputSpecEndToEndContract(unittest.TestCase):
    """Verify the minimal and native Phase 1 examples in docs/INPUT_SPEC.md parse, align, and deduce."""

    def test_minimal_five_layer_workspace_syncs_and_aligns_with_zero_orphans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "demo-ws"
            _seed_minimal_app(ws_dir / "repos" / "orders-api")
            _write_json(
                ws_dir / "sources" / "code" / "semgrep.sarif.json",
                _make_sarif("orders-api/app.py", 10),
            )
            _write_json(
                ws_dir / "sources" / "baseline" / "baseline.json",
                {
                    "provider": "defender",
                    "controls": [
                        {
                            "control_id": "DEF-PRIV-001",
                            "node_id": "baseline-orders-priv",
                            "title": "Disallow privileged container security context",
                            "status": "failed",
                            "severity": "HIGH",
                            "service": "orders-api",
                            "image": "orders-api:1.4",
                        }
                    ],
                },
            )
            _write_json(
                ws_dir / "sources" / "cloud" / "infra.json",
                {
                    "network_entries": [
                        {
                            "node_id": "net-internet",
                            "name": "Public ALB",
                            "public_exposed": True,
                            "cidr": "0.0.0.0/0",
                        }
                    ],
                    "ingress_routes": [
                        {
                            "node_id": "ing-orders",
                            "name": "Orders Ingress",
                            "path_prefix": "/api/v1/orders",
                            "service": "orders-api",
                            "waf_policy_id": "waf-orders",
                        }
                    ],
                    "containers": [
                        {
                            "node_id": "ctr-orders",
                            "name": "orders-api:1.4",
                            "service": "orders-api",
                            "image": "orders-api:1.4",
                            "egress_open": True,
                            "readonly_rootfs": False,
                            "privileged": True,
                        }
                    ],
                    "iam_roles": [
                        {
                            "node_id": "OrdersAdminRole",
                            "name": "OrdersAdminRole",
                            "permissions": ["rds-data:*"],
                        }
                    ],
                    "crown_jewels": [
                        {
                            "node_id": "rds-orders-prod",
                            "name": "Orders Prod DB",
                            "sensitivity": "critical",
                        }
                    ],
                    "edges": [
                        {
                            "source_id": "net-internet",
                            "target_id": "waf-orders",
                            "relation": "ALLOWS_TRAFFIC",
                        },
                        {
                            "source_id": "ctr-orders",
                            "target_id": "OrdersAdminRole",
                            "relation": "ASSUMES_ROLE",
                        },
                        {
                            "source_id": "OrdersAdminRole",
                            "target_id": "rds-orders-prod",
                            "relation": "CAN_ACCESS",
                        },
                    ],
                },
            )
            _write_text(
                ws_dir / "sources" / "waf" / "coraza.conf",
                "\n".join(
                    [
                        "SecRuleEngine On",
                        'SecRule ARGS "@detectSQLi" "id:942100,phase:2,deny,status:403,t:lowercase,t:urldecode,tag:\'attack-sqli\',msg:\'SQLi\'"',
                    ]
                )
                + "\n",
            )
            _write_json(
                ws_dir / "sources" / "edr" / "edr_snapshot.json",
                {
                    "provider": "crowdstrike-falcon",
                    "policies": [
                        {
                            "policy_id": "edr-policy-orders",
                            "name": "Orders Detect Only Policy",
                            "policy_mode": "detect_only",
                            "covered_tactics": ["execution", "discovery"],
                        }
                    ],
                    "agents": [
                        {
                            "agent_id": "edr-agent-orders",
                            "service": "orders-api",
                            "host": "orders-node-01",
                            "agent_status": "online",
                            "policy_id": "edr-policy-orders",
                            "version": "7.14.0",
                        }
                    ],
                },
            )
            _write_text(
                ws_dir / "wallfacer.yaml",
                "\n".join(
                    [
                        "project_id: demo-service",
                        "name: Demo 5-Layer Workspace",
                        "repo_paths:",
                        "  - repos/orders-api",
                        "crown_jewel_ids:",
                        "  - rds-orders-prod",
                        "sources:",
                        "  - source_id: src-code",
                        "    layer: code",
                        "    provider: semgrep",
                        "    mode: offline_snapshot",
                        "    location: sources/code/semgrep.sarif.json",
                        "    options:",
                        "      service: orders-api",
                        "  - source_id: src-baseline",
                        "    layer: host",
                        "    provider: trivy",
                        "    mode: offline_snapshot",
                        "    location: sources/baseline",
                        "    options:",
                        "      service: orders-api",
                        "  - source_id: src-cloud",
                        "    layer: cloud",
                        "    provider: json",
                        "    mode: offline_snapshot",
                        "    location: sources/cloud/infra.json",
                        "  - source_id: src-waf",
                        "    layer: waf",
                        "    provider: coraza",
                        "    mode: offline_snapshot",
                        "    location: sources/waf/coraza.conf",
                        "    options:",
                        "      policy_id: waf-orders",
                        "      service: orders-api",
                        "      scope_path: /api/v1/orders",
                        "  - source_id: src-edr",
                        "    layer: edr",
                        "    provider: crowdstrike",
                        "    mode: offline_snapshot",
                        "    location: sources/edr/edr_snapshot.json",
                        "",
                    ]
                ),
            )

            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(ws_dir))
            statuses = manager.check_sources(ws, persist=False)
            self.assertEqual(
                set(statuses.values()),
                {ConnectorStatus.CONNECTED},
            )

            store = SecurityGraph()
            status = manager.sync_sources(ws, store=store, persist=False)
            self.assertTrue(
                all(st == ConnectorStatus.SYNCED for st in status.source_statuses.values())
            )

            DeterministicEntityAligner().align(
                store,
                project_id=ws.project_id,
                bindings=ws.deployment_bindings,
            )
            final_status = manager.get_status(ws, store=store)
            self.assertEqual(final_status.unaligned_node_ids, [])

            chains = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=ws.project_id)
            self.assertEqual(len(chains), 1)
            gates = {gate.gate_id: gate.verdict for gate in chains[0].gates}
            self.assertEqual(gates["gate-p1-edr"], GateVerdict.BYPASSED)
            self.assertEqual(gates["gate-p2-persistence"], GateVerdict.BYPASSED)
            self.assertEqual(gates["gate-p2-priv-esc"], GateVerdict.BYPASSED)
            self.assertEqual(gates["gate-p3-waf"], GateVerdict.PARTIAL)
            self.assertEqual(gates["gate-p3-perimeter"], GateVerdict.BYPASSED)

    def test_native_parsers_and_hardened_gate_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "native-ws"
            _seed_minimal_app(ws_dir / "repos" / "orders-api")
            _write_json(
                ws_dir / "sources" / "code" / "semgrep.sarif.json",
                _make_sarif("orders-api/app.py", 10, vuln_type="CMD_INJECTION", cwe="CWE-78"),
            )
            # Native Trivy JSON (PASS misconfiguration + CVE)
            _write_json(
                ws_dir / "sources" / "baseline" / "trivy.json",
                {
                    "ArtifactName": "orders-api:1.4",
                    "Results": [
                        {
                            "Target": "requirements.txt",
                            "Vulnerabilities": [
                                {
                                    "VulnerabilityID": "CVE-2026-0001",
                                    "PkgName": "flask",
                                    "Severity": "MEDIUM",
                                }
                            ],
                            "Misconfigurations": [
                                {
                                    "ID": "AVD-KSV-001",
                                    "Title": "Readonly rootfs",
                                    "Status": "PASS",
                                    "Severity": "LOW",
                                }
                            ],
                        }
                    ],
                },
            )
            # Native Terraform show -json (isolated internal SG + instance + iam_role + rds crown jewel)
            _write_json(
                ws_dir / "sources" / "cloud" / "tfplan.json",
                {
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "type": "aws_security_group",
                                    "address": "aws_security_group.internal",
                                    "values": {
                                        "name": "internal-sg",
                                        "vpc_id": "vpc-prod",
                                        "ingress": [{"cidr_blocks": ["10.0.0.0/16"]}],
                                        "egress": [],
                                    },
                                },
                                {
                                    "type": "aws_instance",
                                    "address": "aws_instance.orders_host",
                                    "values": {
                                        "name": "orders-host",
                                        "vpc_id": "vpc-prod",
                                        "private_ip": "10.0.1.15",
                                        "iam_role": "aws_iam_role.orders",
                                    },
                                },
                                {
                                    "type": "aws_iam_role",
                                    "address": "aws_iam_role.orders",
                                    "values": {"name": "orders-role", "vpc_id": "vpc-prod"},
                                },
                                {
                                    "type": "aws_rds_cluster",
                                    "address": "aws_rds_cluster.prod",
                                    "values": {"identifier": "orders-db", "vpc_id": "vpc-prod"},
                                },
                            ]
                        }
                    }
                },
            )
            # Native K8s Deployment + Ingress + Normalized WAF JSON (detection_only) + Nginx conf
            _write_text(
                ws_dir / "sources" / "cloud" / "k8s.yaml",
                "\n".join(
                    [
                        "apiVersion: apps/v1",
                        "kind: Deployment",
                        "metadata:",
                        "  name: orders-api",
                        "  namespace: prod",
                        "spec:",
                        "  template:",
                        "    spec:",
                        "      serviceAccountName: aws_iam_role.orders",
                        "      containers:",
                        "        - name: app",
                        "          image: orders-api:1.4",
                        "          securityContext:",
                        "            privileged: false",
                        "            readOnlyRootFilesystem: true",
                        "---",
                        "apiVersion: networking.k8s.io/v1",
                        "kind: Ingress",
                        "metadata:",
                        "  name: orders-ingress",
                        "  annotations:",
                        "    wallfacer.io/waf-policy: waf-orders-json",
                        "spec:",
                        "  rules:",
                        "    - http:",
                        "        paths:",
                        "          - path: /api/v1/orders",
                        "            backend:",
                        "              service:",
                        "                name: orders-api",
                        "",
                    ]
                ),
            )
            _write_json(
                ws_dir / "sources" / "cloud" / "links.json",
                {
                    "edges": [
                        {
                            "source_id": "aws_iam_role.orders",
                            "target_id": "aws_rds_cluster.prod",
                            "relation": "CAN_ACCESS",
                            "summary": "orders role can query production RDS cluster",
                        }
                    ]
                },
            )
            _write_text(
                ws_dir / "sources" / "nginx" / "orders.conf",
                "\n".join(
                    [
                        "upstream orders_backend {",
                        "    server 10.0.1.15:8080;",
                        "}",
                        "server {",
                        "    listen 443;",
                        "    location /edge {",
                        "        rewrite ^/edge/(.*)$ /api/v1/$1 break;",
                        "        proxy_pass http://orders_backend;",
                        "    }",
                        "}",
                        "",
                    ]
                ),
            )
            _write_json(
                ws_dir / "sources" / "waf" / "waf.json",
                {
                    "policy_id": "waf-orders-json",
                    "name": "Orders JSON WAF",
                    "mode": "detection_only",
                    "service": "orders-api",
                    "scope_path": "/api/v1/orders",
                    "rules": [
                        {
                            "rule_id": "942100",
                            "variables": "ARGS",
                            "operator": "@detectSQLi",
                            "action": "log",
                            "transforms": ["urldecode"],
                            "tags": ["attack-sqli"],
                        }
                    ],
                },
            )
            _write_json(
                ws_dir / "sources" / "edr" / "edr.json",
                {
                    "provider": "wazuh",
                    "policies": [
                        {
                            "policy_id": "edr-block-pol",
                            "policy_mode": "block",
                            "covered_tactics": ["execution"],
                        }
                    ],
                    "agents": [
                        {
                            "agent_id": "agent-01",
                            "service": "orders-api",
                            "agent_status": "online",
                            "policy_id": "edr-block-pol",
                        }
                    ],
                },
            )
            _write_json(
                ws_dir / "wallfacer.yaml",
                {
                    "project_id": "native-contract",
                    "name": "Native Format Contract Test",
                    "repo_paths": ["repos/orders-api"],
                    "crown_jewel_ids": ["aws_rds_cluster.prod"],
                    "sources": [
                        {
                            "source_id": "src-code",
                            "layer": "code",
                            "provider": "codeql",
                            "location": "sources/code/semgrep.sarif.json",
                            "options": {"service": "orders-api"},
                        },
                        {
                            "source_id": "src-trivy",
                            "layer": "host",
                            "provider": "trivy",
                            "location": "sources/baseline/trivy.json",
                        },
                        {
                            "source_id": "src-cloud",
                            "layer": "cloud",
                            "provider": "terraform",
                            "location": "sources/cloud",
                            "options": {"network_scope": "vpc-prod", "cluster": "prod-eks"},
                        },
                        {
                            "source_id": "src-nginx",
                            "layer": "cloud",
                            "provider": "nginx",
                            "location": "sources/nginx/orders.conf",
                            "options": {
                                "host_id": "aws_instance.orders_host",
                                "service": "orders-api",
                                "network_scope": "vpc-prod",
                                "network_entry_id": "aws_security_group.internal",
                                "waf_policy_id": "waf-orders-json",
                            },
                        },
                        {
                            "source_id": "src-waf",
                            "layer": "waf",
                            "provider": "aws-waf",
                            "location": "sources/waf/waf.json",
                        },
                        {
                            "source_id": "src-edr",
                            "layer": "edr",
                            "provider": "wazuh",
                            "location": "sources/edr/edr.json",
                        },
                    ],
                    "deployment_bindings": [
                        {
                            "binding_id": "bind-orders",
                            "service": "orders-api",
                            "repo_path": "repos/orders-api",
                            "network_scope": "vpc-prod",
                            "host_ids": ["aws_instance.orders_host"],
                            "image": "orders-api:1.4",
                        }
                    ],
                },
            )

            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(ws_dir))
            store = SecurityGraph()
            status = manager.sync_sources(ws, store=store, persist=False)
            self.assertTrue(
                all(st == ConnectorStatus.SYNCED for st in status.source_statuses.values())
            )
            DeterministicEntityAligner().align(
                store, project_id=ws.project_id, bindings=ws.deployment_bindings
            )

            nodes = store.list_nodes(project_id=ws.project_id)
            node_types = {n.node_type for n in nodes}
            for expected in (
                NodeType.CODE_ENDPOINT,
                NodeType.CODE_SINK,
                NodeType.VULNERABILITY,
                NodeType.BASELINE_CONTROL,
                NodeType.NETWORK_ENTRY,
                NodeType.INGRESS_ROUTE,
                NodeType.CONTAINER,
                NodeType.HOST,
                NodeType.IAM_ROLE,
                NodeType.CROWN_JEWEL,
                NodeType.WAF_POLICY,
                NodeType.WAF_RULE,
                NodeType.EDR_AGENT,
                NodeType.EDR_POLICY,
            ):
                with self.subTest(node_type=expected):
                    self.assertIn(expected, node_types)

            # Verify nginx rewrite, detection_only WAF, and online blocking EDR behavior in deduction
            chains = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=ws.project_id)
            self.assertGreaterEqual(len(chains), 1)
            gates = {g.gate_id: g.verdict for g in chains[0].gates}
            self.assertEqual(gates["gate-p1-edr"], GateVerdict.BLOCKED)
            self.assertEqual(gates["gate-p3-waf"], GateVerdict.BYPASSED)

    def test_secret_hygiene_rejects_plaintext_credentials_and_bad_env_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "bad-secret"
            _write_json(
                ws_dir / "wallfacer.yaml",
                {
                    "project_id": "bad-secret",
                    "name": "Bad Secret Manifest",
                    "sources": [
                        {
                            "source_id": "src-waf",
                            "layer": "waf",
                            "provider": "safeline",
                            "mode": "online_readonly",
                            "options": {"password": "stub-password-aaa"},
                        }
                    ],
                },
            )
            with self.assertRaisesRegex(ValueError, "Plaintext credential option"):
                LocalWorkspaceManager().load_workspace(str(ws_dir))

            _write_json(
                ws_dir / "wallfacer.yaml",
                {
                    "project_id": "bad-env-key",
                    "name": "Bad Env Key Manifest",
                    "sources": [
                        {
                            "source_id": "src-waf",
                            "layer": "waf",
                            "provider": "safeline",
                            "mode": "online_readonly",
                            "secret_env_keys": ["not a valid env key"],
                        }
                    ],
                },
            )
            with self.assertRaisesRegex(ValueError, "secret_env_keys"):
                LocalWorkspaceManager().load_workspace(str(ws_dir))


if __name__ == "__main__":
    unittest.main()
