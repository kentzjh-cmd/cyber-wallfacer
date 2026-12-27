"""N4-1 tests: online read-only cloud/K8s connectors, offline-mocked.

Pins the N4-1 contract from PRD §4 / ARCH §3.3:

1. connectors perform read-only calls only (K8s: GET only; AWS IAM: Get* / List* /
   Describe* only) — any other method is refused before a socket is opened;
2. credentials are referenced by env-var **name** and never persisted into the
   snapshot;
3. the pulled snapshot is normalized by the same `CloudCollector` the offline
   path uses, so online and offline produce identical graph nodes.
"""

from __future__ import annotations

import ast
import io
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.collectors import default_connector_registry
from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.live import (
    AwsIamApiClient,
    AwsIamSnapshotExporter,
    K8sApiClient,
    K8sSnapshotExporter,
)
from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig, NodeType


class _FakeHttpResponse:
    def __init__(self, payload: dict[str, Any] | str, status: int = 200) -> None:
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        self._buf = io.BytesIO(raw.encode("utf-8"))
        self.status = status
        self.headers = Message()

    def read(self, *args: Any) -> bytes:
        return self._buf.read()

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _http_error(url: str, code: int, body: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url=url,
        code=code,
        msg="err",
        hdrs=Message(),
        fp=io.BytesIO(body.encode("utf-8")),
    )


def _k8s_items(url: str) -> _FakeHttpResponse:
    if url.endswith("/api/v1/namespaces"):
        return _FakeHttpResponse({"items": [{"metadata": {"name": "prod"}}]})
    if url.endswith("/apis/apps/v1/deployments"):
        return _FakeHttpResponse(
            {
                "items": [
                    {
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "metadata": {"name": "payments-api", "namespace": "prod"},
                        "spec": {
                            "template": {
                                "metadata": {"labels": {"app": "payments-api"}},
                                "spec": {
                                    "serviceAccountName": "payments-sa",
                                    "containers": [
                                        {
                                            "name": "api",
                                            "image": "registry.example.internal/payments-api:1.4.2",
                                            "securityContext": {
                                                "privileged": False,
                                                "readOnlyRootFilesystem": True,
                                            },
                                        }
                                    ],
                                },
                            }
                        },
                    }
                ]
            }
        )
    if url.endswith("/api/v1/serviceaccounts"):
        return _FakeHttpResponse(
            {
                "items": [
                    {
                        "kind": "ServiceAccount",
                        "metadata": {"name": "payments-sa", "namespace": "prod"},
                    }
                ]
            }
        )
    if url.endswith("/apis/rbac.authorization.k8s.io/v1/clusterroles"):
        return _FakeHttpResponse(
            {
                "items": [
                    {
                        "kind": "ClusterRole",
                        "metadata": {"name": "secret-reader-admin"},
                        "rules": [
                            {
                                "apiGroups": [""],
                                "resources": ["secrets", "pods/exec"],
                                "verbs": ["get", "list", "create"],
                            }
                        ],
                    }
                ]
            }
        )
    if url.endswith("/apis/networking.k8s.io/v1/networkpolicies"):
        return _FakeHttpResponse(
            {
                "items": [
                    {
                        "kind": "NetworkPolicy",
                        "metadata": {"name": "payments-deny-egress", "namespace": "prod"},
                        "spec": {
                            "podSelector": {"matchLabels": {"app": "payments-api"}},
                            "policyTypes": ["Egress"],
                            "egress": [{"to": [{"namespaceSelector": {}}]}],
                        },
                    }
                ]
            }
        )
    return _FakeHttpResponse({"items": []})


class K8sLiveConnectorTests(unittest.TestCase):
    def test_only_get_is_issued(self) -> None:
        methods: list[str] = []

        def fake_urlopen(request: urllib.request.Request, **kwargs: Any) -> _FakeHttpResponse:
            methods.append(request.get_method())
            return _k8s_items(request.full_url)

        with tempfile.TemporaryDirectory() as tmp:
            client = K8sApiClient(base_url="https://k8s.example.internal:6443", token_env="K8S_TOKEN")
            with mock.patch.object(urllib.request, "urlopen", fake_urlopen):
                written = K8sSnapshotExporter(client=client, out_dir=Path(tmp)).export()
            self.assertTrue(written)
            self.assertTrue(methods)
            self.assertEqual(set(methods), {"GET"})

    def test_token_read_from_env_by_name_and_never_persisted(self) -> None:
        seen_headers: list[dict[str, str]] = []

        def fake_urlopen(request: urllib.request.Request, **kwargs: Any) -> _FakeHttpResponse:
            seen_headers.append({k.lower(): v for k, v in request.header_items()})
            return _k8s_items(request.full_url)

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict("os.environ", {"K8S_TOKEN": "super-secret-token"}):
                client = K8sApiClient(base_url="https://k8s.example.internal:6443")
                with mock.patch.object(urllib.request, "urlopen", fake_urlopen):
                    written = K8sSnapshotExporter(client=client, out_dir=Path(tmp)).export()
            self.assertTrue(any(h.get("authorization") == "Bearer super-secret-token" for h in seen_headers))
            for path in written:
                self.assertNotIn("super-secret-token", path.read_text(encoding="utf-8"))

    def test_snapshot_is_normalized_by_cloud_collector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = K8sApiClient(base_url="https://k8s.example.internal:6443")
            with mock.patch.object(urllib.request, "urlopen", lambda req, **kw: _k8s_items(req.full_url)):
                written = K8sSnapshotExporter(client=client, out_dir=Path(tmp)).export()
            cfg = DataSourceConfig(
                source_id="src-k8s",
                layer=ControlLayer.CLOUD,
                provider="k8s",
                mode=ConnectorMode.ONLINE_READONLY,
                location=str(written[0]),
                options={"cluster": "prod-eks-01", "network_scope": "aws-prod-vpc"},
            )
            nodes, _edges = CloudCollector().collect(cfg, project_id="p1")
            node_ids = {n.node_id for n in nodes}
            self.assertIn("sa:prod:payments-sa", node_ids)
            self.assertIn("netpol:prod:payments-deny-egress", node_ids)
            self.assertIn("k8s-clusterrole:secret-reader-admin", node_ids)
            self.assertTrue(any(n.node_type == NodeType.CONTAINER for n in nodes))

    def test_base_url_with_userinfo_or_query_is_rejected(self) -> None:
        for bad in (
            "https://user:pw@k8s.example.internal",
            "https://k8s.example.internal?foo=bar",
            "ftp://k8s.example.internal",
        ):
            client = K8sApiClient(base_url=bad)
            with self.assertRaises(ValueError):
                client.get("/api/v1/namespaces")

    def test_forbidden_resource_type_is_skipped_best_effort(self) -> None:
        calls: list[str] = []

        def fake_urlopen(request: urllib.request.Request, **kwargs: Any) -> _FakeHttpResponse:
            calls.append(request.full_url)
            if "networkpolicies" in request.full_url:
                raise _http_error(request.full_url, 403, "forbidden")
            return _k8s_items(request.full_url)

        with tempfile.TemporaryDirectory() as tmp:
            client = K8sApiClient(base_url="https://k8s.example.internal:6443")
            with mock.patch.object(urllib.request, "urlopen", fake_urlopen):
                written = K8sSnapshotExporter(client=client, out_dir=Path(tmp)).export()
            self.assertTrue(written)
            docs = json.loads(written[0].read_text(encoding="utf-8"))
            self.assertTrue(docs)
            self.assertNotIn("NetworkPolicy", {d.get("kind") for d in docs})


class AwsIamLiveConnectorTests(unittest.TestCase):
    def test_only_read_verbs_are_permitted(self) -> None:
        client = AwsIamApiClient(base_url="https://iam.amazonaws.com")
        for verb in ("DeleteRole", "CreateRole", "PutRolePolicy", "UpdateRole"):
            with self.assertRaises(PermissionError):
                client.call(verb)
        for verb in ("ListRoles", "GetAccountAuthorizationDetails", "DescribeRoles"):
            # read verbs pass the guard (network mocked below)
            with mock.patch.object(
                urllib.request, "urlopen", lambda req, **kw: _FakeHttpResponse({"Roles": []})
            ):
                client.call(verb)

    def test_export_writes_roles_snapshot_and_skips_credential_values(self) -> None:
        roles = [
            {
                "RoleName": "prod-admin-unguarded",
                "Arn": "arn:aws:iam::111122223333:role/prod-admin-unguarded",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "*"},
                            "Action": "sts:AssumeRole",
                        }
                    ]
                },
                "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess"}],
                "RolePolicyList": [
                    {
                        "PolicyDocument": {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "*",
                                    "Resource": "*",
                                }
                            ]
                        }
                    }
                ],
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            client = AwsIamApiClient(base_url="https://iam.amazonaws.com")
            with mock.patch.object(
                urllib.request, "urlopen", lambda req, **kw: _FakeHttpResponse({"Roles": roles})
            ):
                written = AwsIamSnapshotExporter(client=client, out_dir=Path(tmp)).export()
            self.assertEqual(len(written), 1)
            payload = json.loads(written[0].read_text(encoding="utf-8"))
            self.assertEqual(payload["Roles"][0]["RoleName"], "prod-admin-unguarded")
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", written[0].read_text(encoding="utf-8"))

            cfg = DataSourceConfig(
                source_id="src-iam",
                layer=ControlLayer.CLOUD,
                provider="aws-iam",
                mode=ConnectorMode.ONLINE_READONLY,
                location=str(written[0]),
                options={"network_scope": "aws-prod-vpc"},
            )
            nodes, _edges = CloudCollector().collect(cfg, project_id="p1")
            iam = [n for n in nodes if n.node_id.startswith("iam:")]
            self.assertTrue(iam)
            self.assertTrue(any(n.attributes.get("is_admin") for n in iam))

    def test_signer_is_applied_when_supplied(self) -> None:
        signed: list[str] = []

        def signer(request: urllib.request.Request, verb: str) -> None:
            signed.append(verb)
            request.add_header("X-Test-Signed", verb)

        client = AwsIamApiClient(base_url="https://iam.amazonaws.com", signer=signer)
        with mock.patch.object(
            urllib.request, "urlopen", lambda req, **kw: _FakeHttpResponse({"Roles": []})
        ):
            client.list_roles()
        self.assertEqual(signed, ["ListRoles"])


class RegistryAndCliWiringTests(unittest.TestCase):
    def test_k8s_and_aws_iam_providers_support_online_read_only(self) -> None:
        registry = default_connector_registry()
        by_provider = {
            spec.provider: spec for spec in registry.list_specs(layer=ControlLayer.CLOUD)
        }
        for provider in ("k8s", "aws-iam"):
            spec = by_provider.get(provider)
            self.assertIsNotNone(spec, provider)
            assert spec is not None
            self.assertIn(ConnectorMode.ONLINE_READONLY, tuple(spec.supported_modes))
        for alias in ("kubernetes", "aws_iam", "aws"):
            self.assertIsNotNone(registry.resolve(ControlLayer.CLOUD, alias), alias)

    def test_live_adapters_never_import_third_party_modules(self) -> None:
        live_dir = Path(__file__).resolve().parent.parent / "src" / "wallfacer" / "collectors" / "live"
        allowed = {
            "json",
            "base64",
            "os",
            "re",
            "shutil",
            "ssl",
            "subprocess",
            "urllib",
            "http",
            "contextlib",
            "pathlib",
            "dataclasses",
            "typing",
            "datetime",
            "hashlib",
            "collections",
            "socket",
            "string",
            "tempfile",
            "textwrap",
            "__future__",
        }
        for py in sorted(live_dir.glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertTrue(top in allowed or top == "wallfacer", f"{py.name}: {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    top = module.split(".", 1)[0]
                    if node.level:
                        continue
                    self.assertTrue(top in allowed or top == "wallfacer", f"{py.name}: {module}")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
