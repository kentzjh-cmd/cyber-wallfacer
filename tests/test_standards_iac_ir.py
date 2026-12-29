"""Unit tests for the evaluated IaC IR adapter (N7-2a)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors import default_connector_registry
from wallfacer.collectors.standards.iac_ir import EvaluatedIacCollector
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    RelationType,
    WorkspaceConfig,
)
from wallfacer.workspace.manifest import build_asset_manifest, diff_manifests

_TF_PLAN = {
    "planned_values": {
        "root_module": {
            "resources": [
                {
                    "type": "aws_lb",
                    "address": "aws_lb.orders",
                    "values": {"name": "orders-alb", "internal": False},
                }
            ],
            "child_modules": [
                {
                    "resources": [
                        {
                            "type": "aws_security_group",
                            "address": "module.net.aws_security_group.web",
                            "values": {
                                "name": "web-sg",
                                "ingress": [
                                    {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}
                                ],
                                "egress": [],
                            },
                        },
                        {
                            "type": "aws_iam_role_policy",
                            "address": "module.iam.aws_iam_role_policy.admin",
                            "values": {
                                "role": "orders-role",
                                "policy": json.dumps(
                                    {"Statement": [{"Effect": "Allow", "Action": ["s3:*", "rds:Describe*"], "Resource": "*"}]}
                                ),
                            },
                        },
                    ]
                }
            ],
        }
    }
}

_TF_STATE_V4 = {
    "version": 4,
    "resources": [
        {
            "type": "aws_s3_bucket",
            "name": "orders_data",
            "instances": [{"attributes": {"bucket": "orders-prod-data", "arn": "arn:aws:s3:::orders-prod-data"}}],
        },
        {
            "type": "google_compute_firewall",
            "name": "allow_ssh",
            "instances": [
                {
                    "attributes": {
                        "name": "allow-ssh",
                        "source_ranges": ["0.0.0.0/0"],
                        "allow": [{"protocol": "tcp", "ports": ["22"]}],
                    }
                }
            ],
        },
    ],
}

_K8S_RENDERED = """\
apiVersion: v1
kind: Service
metadata:
  name: orders-api
  namespace: prod
spec:
  type: LoadBalancer
  ports:
    - port: 443
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: orders-ing
  namespace: prod
spec:
  rules:
    - host: orders.example.com
      http:
        paths:
          - path: /api
            backend:
              service:
                name: orders-api
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: orders-np
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: orders-api
  ingress:
    - from: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: orders-admin-binding
roleRef:
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: orders-sa
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders-api
  namespace: prod
spec:
  template:
    spec:
      serviceAccountName: orders-sa
      hostNetwork: false
      containers:
        - name: web
          image: orders-api:1.0
          securityContext:
            privileged: true
"""


class EvaluatedIacAdapterTests(unittest.TestCase):
    def test_registry_resolves_iac_ir(self) -> None:
        reg = default_connector_registry()
        self.assertIsInstance(reg.resolve(ControlLayer.CLOUD, "iac_ir"), EvaluatedIacCollector)

    def test_terraform_plan_state_and_k8s_yaml_align_corridor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tfplan.json").write_text(json.dumps(_TF_PLAN), encoding="utf-8")
            (root / "terraform.tfstate").write_text(json.dumps(_TF_STATE_V4), encoding="utf-8")
            (root / "rendered.yaml").write_text(_K8S_RENDERED, encoding="utf-8")

            cfg = DataSourceConfig(
                source_id="src-iac",
                layer=ControlLayer.CLOUD,
                provider="iac_ir",
                location=str(root),
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                options={
                    "network_scope": "prod-vpc",
                    "crown_jewel_ids": ["aws_s3_bucket.orders_data"],
                },
            )
            col = EvaluatedIacCollector()
            self.assertTrue(col.health_check(cfg).ok)
            nodes, edges = col.collect(cfg, project_id="proj-iac")

            by_id = {n.node_id: n for n in nodes}
            self.assertIn("aws_lb.orders", by_id)
            self.assertIn("module.net.aws_security_group.web", by_id)
            self.assertFalse(by_id["module.net.aws_security_group.web"].attributes["public"])
            self.assertIn("google_compute_firewall.allow_ssh", by_id)
            self.assertTrue(by_id["google_compute_firewall.allow_ssh"].attributes["public"])
            self.assertEqual(by_id["aws_s3_bucket.orders_data"].node_type, NodeType.CROWN_JEWEL)
            self.assertTrue(by_id["module.iam.aws_iam_role_policy.admin"].attributes["is_admin"])
            self.assertTrue(by_id["k8s-role:cluster-admin"].attributes["privileged"])
            self.assertTrue(by_id["k8s-ctr:prod:orders-api:web"].attributes["privileged"])
            self.assertIn("k8s-np:prod:orders-np", by_id)

            store = SecurityGraph()
            for n in nodes:
                store.upsert_node(n)
            for e in edges:
                store.upsert_edge(e)
            DeterministicEntityAligner().align(store, project_id="proj-iac")

            assumes = [
                e for e in store.list_edges(project_id="proj-iac")
                if e.relation == RelationType.ASSUMES_ROLE
            ]
            self.assertTrue(assumes)
            can_assume = [
                e for e in store.list_edges(project_id="proj-iac")
                if e.relation == RelationType.CAN_ASSUME_ROLE
            ]
            self.assertTrue(can_assume)

    def test_single_sg_cidr_change_triggers_config_and_rules_axes_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "tfplan.json"
            plan_path.write_text(json.dumps(_TF_PLAN), encoding="utf-8")
            ws = WorkspaceConfig(
                project_id="proj-iac",
                name="IaC Test",
                root_dir=tmp,
                sources=(
                    DataSourceConfig(
                        source_id="src-iac",
                        layer=ControlLayer.CLOUD,
                        provider="iac_ir",
                        location=str(plan_path),
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    ),
                ),
            )
            col = EvaluatedIacCollector()
            n1, e1 = col.collect(ws.sources[0], project_id="proj-iac")
            s1 = SecurityGraph()
            for n in n1:
                s1.upsert_node(n)
            for e in e1:
                s1.upsert_edge(e)
            m1 = build_asset_manifest(ws, s1, run_id="r1")

            mutated = json.loads(json.dumps(_TF_PLAN))
            mutated["planned_values"]["root_module"]["child_modules"][0]["resources"][0]["values"][
                "ingress"
            ][0]["cidr_blocks"] = ["0.0.0.0/0"]
            plan_path.write_text(json.dumps(mutated), encoding="utf-8")
            n2, e2 = col.collect(ws.sources[0], project_id="proj-iac")
            s2 = SecurityGraph()
            for n in n2:
                s2.upsert_node(n)
            for e in e2:
                s2.upsert_edge(e)
            m2 = build_asset_manifest(ws, s2, run_id="r2")

            cs = diff_manifests(m1, m2)
            self.assertTrue(cs.code.is_empty)
            self.assertTrue(cs.vulnerabilities.is_empty)
            self.assertFalse(cs.config.is_empty)
            self.assertFalse(cs.rules.is_empty)
            self.assertIn("module.net.aws_security_group.web", cs.rules.modified)


if __name__ == "__main__":
    unittest.main()
