"""Regression tests for Round 2B pstack collectors and web API fixes."""

from __future__ import annotations

import json
import tempfile
import unittest
from unittest.mock import patch

from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.code_java import _extract_auth_from_annotations
from wallfacer.collectors.live.aws_iam import AwsIamApiClient
from wallfacer.collectors.live.k8s import DEFAULT_K8S_RESOURCES, K8sApiClient, _to_manifest
from wallfacer.collectors.live.safeline import _event_action, _site_mode
from wallfacer.collectors.live.wazuh import _enforcing_active_response
from wallfacer.models import ControlLayer, DataSourceConfig, NodeType


class PstackR2BCollectorsTests(unittest.TestCase):
    def test_k8s_resources_include_api_versions_and_preserve_labels(self) -> None:
        seen_paths: list[str] = []

        class _FakeK8s(K8sApiClient):
            def get(self, path: str) -> dict[str, object]:
                seen_paths.append(path)
                return {"items": []}

        client = _FakeK8s("https://127.0.0.1:6443")
        for res in DEFAULT_K8S_RESOURCES:
            client.list_objects(res)
        self.assertIn("/apis/apps/v1/deployments", seen_paths)
        self.assertIn("/apis/networking.k8s.io/v1/networkpolicies", seen_paths)
        self.assertIn("/apis/rbac.authorization.k8s.io/v1/clusterroles", seen_paths)
        self.assertIn("/api/v1/pods", seen_paths)

        doc = _to_manifest(
            ("", "pods"),
            {"metadata": {"name": "web-0", "namespace": "prod", "labels": {"app": "web"}}},
        )
        self.assertEqual(doc["metadata"]["labels"], {"app": "web"})

    def test_aws_iam_preserves_action_casing_and_unwraps_query_response(self) -> None:
        captured_urls: list[str] = []

        class _Resp:
            def __init__(self, data: bytes) -> None:
                self._data = data

            def read(self, _n: int = -1) -> bytes:
                return self._data

            def __enter__(self) -> _Resp:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

        def _fake_open(req: object, **_kwargs: object) -> _Resp:
            captured_urls.append(req.full_url)  # type: ignore[attr-defined]
            return _Resp(
                json.dumps(
                    {
                        "ListRolesResponse": {
                            "ListRolesResult": {"Roles": [{"RoleName": "Admin"}]}
                        }
                    }
                ).encode()
            )

        client = AwsIamApiClient("https://iam.amazonaws.com")
        with patch("urllib.request.urlopen", _fake_open):
            roles = client.list_roles()
        self.assertEqual(roles, [{"RoleName": "Admin"}])
        self.assertIn("Action=ListRoles", captured_urls[0])

    def test_cloud_collector_rejects_if_exists_mfa_wildcards_and_empty_selectors(self) -> None:
        self.assertFalse(
            CloudCollector._condition_requires_mfa(
                {"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}}
            )
        )
        self.assertFalse(
            CloudCollector._condition_requires_external_id(
                {"StringLike": {"sts:ExternalId": "prefix-*"}}
            )
        )
        self.assertFalse(
            CloudCollector._statement_trust_restricted(
                {
                    "Principal": {"AWS": "arn:aws:iam::*:root"},
                    "Condition": {"StringEquals": {"a": "b"}},
                }
            )
        )
        self.assertTrue(
            CloudCollector._network_policy_rule_allows_all(
                [{"to": [{"namespaceSelector": {}}]}], "to"
            )
        )
        self.assertTrue(
            CloudCollector._network_policy_rule_allows_all(
                [{"from": [{"podSelector": {}}]}], "from"
            )
        )

    def test_sarif_clustering_preserves_all_occurrence_lines_for_calls_edges(self) -> None:
        sarif = {
            "runs": [
                {
                    "tool": {"driver": {"name": "semgrep", "rules": []}},
                    "results": [
                        {
                            "ruleId": "py.sqli",
                            "message": {"text": "sqli"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "views.py"},
                                        "region": {"startLine": 20},
                                    }
                                }
                            ],
                        },
                        {
                            "ruleId": "py.sqli",
                            "message": {"text": "sqli"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "views.py"},
                                        "region": {"startLine": 200},
                                    }
                                }
                            ],
                        },
                    ],
                }
            ]
        }
        nodes, _edges, sinks = CodeCollector().parse_sarif_data(
            sarif, source_name="semgrep", project_id="p"
        )
        sink_nodes = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
        self.assertEqual(len(sink_nodes), 1)
        self.assertEqual(sorted(line for _n, _uri, line in sinks), [20, 200])

    def test_java_preauthorize_is_anonymous_not_auth_guard(self) -> None:
        self.assertEqual(_extract_auth_from_annotations('@PreAuthorize("isAnonymous()")'), [])
        self.assertEqual(
            _extract_auth_from_annotations("@PreAuthorize(\"hasRole('ADMIN')\")"),
            ["@PreAuthorize"],
        )

    def test_safeline_bool_not_int_and_wazuh_null_ar_command_not_blocking(self) -> None:
        self.assertEqual(_event_action(False), "False")
        self.assertNotEqual(_site_mode({"mode": False}), "block")
        self.assertFalse(_enforcing_active_response({"active-response": {"disabled": "no"}}))

    def test_cloud_collector_handles_empty_json_snapshot_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = DataSourceConfig(
                source_id="src-cloud",
                layer=ControlLayer.CLOUD,
                provider="json",
                location=tmp,
            )
            nodes, edges = CloudCollector().collect(cfg, "p")
            self.assertEqual(nodes, [])
            self.assertEqual(edges, [])


if __name__ == "__main__":
    unittest.main()
