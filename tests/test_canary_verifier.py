"""Unit tests for PR-3 Stage 3 deterministic Canary full-response differential verifier."""

from __future__ import annotations

import json
import unittest

from wallfacer.graph import SecurityGraph
from wallfacer.models import NodeType
from wallfacer.sandbox.canary_verifier import (
    MAX_CANARY_VERIFIER_REQUESTS,
    CanaryRouteTarget,
    run_canary_differential_verifier,
)
from wallfacer.sandbox.http_session import SandboxHttpSession
from wallfacer.sandbox.probe_profile import ProbeResponse
from wallfacer.service.actions.session_finding_actions import action_record_stateful_finding


class _FakeCanaryApp:
    """In-memory multi-role app simulating secondary-field leak & param domain confusion."""

    def __init__(
        self,
        *,
        leak_suggestion: bool = False,
        confuse_ref_param: bool = False,
    ) -> None:
        self.leak_suggestion = leak_suggestion
        self.confuse_ref_param = confuse_ref_param
        self.items: dict[str, dict[str, str]] = {}
        self.calls = 0

    def __call__(
        self,
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        host_header: str = "",
        timeout: int = 15,
    ) -> ProbeResponse:
        self.calls += 1
        role = headers.get("X-Test-Role", "anonymous")
        url = f"{base_url}{entry_point}"

        if method == "POST" and entry_point == "/api/item":
            if role != "admin":
                return ProbeResponse(url=url, status=403, body='{"error":"forbidden"}')
            payload = json.loads(body or "{}")
            item_id = "item-001"
            self.items[item_id] = {"id": item_id, "title": str(payload.get("title") or "")}
            return ProbeResponse(url=url, status=200, body=json.dumps({"id": item_id, "ok": True}))

        if method == "GET" and entry_point == "/api/item/list":
            if role == "admin":
                return ProbeResponse(
                    url=url,
                    status=200,
                    body=json.dumps({"total": len(self.items), "items": list(self.items.values())}),
                )
            suggestions: list[str] = []
            if self.leak_suggestion and params.get("search"):
                prefix = params["search"].lower()
                for item in self.items.values():
                    if prefix in item["title"].lower():
                        suggestions.append(item["title"])
            return ProbeResponse(
                url=url,
                status=200,
                body=json.dumps({"total": 0, "items": [], "suggestions": suggestions}),
            )

        if method == "GET" and entry_point.startswith("/api/item/"):
            item_id = entry_point.rsplit("/", 1)[-1]
            item = self.items.get(item_id)
            if not item:
                return ProbeResponse(url=url, status=404, body='{"error":"not_found"}')
            if role == "admin":
                return ProbeResponse(url=url, status=200, body=json.dumps(item))
            if self.confuse_ref_param and params.get("ref") == "admin":
                return ProbeResponse(url=url, status=200, body=json.dumps(item))
            return ProbeResponse(url=url, status=403, body='{"error":"forbidden"}')

        return ProbeResponse(url=url, status=404, body='{"error":"unknown"}')


class _StaticRoleProvider:
    def can_refresh(self, profile_name: str | None = None) -> bool:
        return False

    def get_headers(
        self,
        profile_name: str | None = None,
        *,
        force_refresh: bool = False,
    ) -> dict[str, str]:
        prof = str(profile_name or "").strip()
        return {"X-Test-Role": prof} if prof and prof != "anonymous" else {}

    def secret_values(self) -> tuple[str, ...]:
        return ()


def _make_session(app: _FakeCanaryApp) -> SandboxHttpSession:
    return SandboxHttpSession(
        direct_base_url="http://127.0.0.1:18080",
        allow_write_prefixes=("/api/item",),
        auth_provider=_StaticRoleProvider(),  # type: ignore[arg-type]
        requester=app,
    )


class TestCanaryDifferentialVerifier(unittest.TestCase):
    def _routes(self) -> list[CanaryRouteTarget]:
        return [
            CanaryRouteTarget(method="POST", path="/api/item", is_write=True),
            CanaryRouteTarget(
                method="GET",
                path="/api/item/list",
                query_params=("search", "limit"),
                is_search_or_list=True,
            ),
            CanaryRouteTarget(
                method="GET",
                path="/api/item/{id}",
                path_params=("id",),
                query_params=("ref",),
            ),
        ]

    def test_catches_secondary_field_canary_leak_and_persists(self) -> None:
        app = _FakeCanaryApp(leak_suggestion=True, confuse_ref_param=False)
        session = _make_session(app)
        report = run_canary_differential_verifier(
            session,
            self._routes(),
            ("admin", "alice"),
            profile_tiers={"admin": "privileged", "alice": "low_priv"},
            canary_marker="wfcanary99aabb",
        )
        self.assertEqual(len(report.findings), 1)
        f = report.findings[0]
        self.assertEqual(f.kind, "canary_response_leak")
        self.assertIn("wfcanary99aabb", f.verbatim_quote)
        self.assertEqual(len(f.receipt_ids), 1)
        self.assertLessEqual(report.requests_sent, MAX_CANARY_VERIFIER_REQUESTS)

        store = SecurityGraph()
        res = action_record_stateful_finding(
            session,
            {
                "title": f.title,
                "vuln_type": f.vuln_type.value,
                "summary": f.detail,
                "receipt_ids": list(f.receipt_ids),
                "verbatim_quotes": {f.receipt_ids[-1]: f.verbatim_quote},
                "entry_point": f.path,
            },
            store=store,
            project_id="p1",
        )
        self.assertTrue(res.data["recorded"])
        obs_nodes = [
            n for n in store.list_nodes("p1") if n.node_type == NodeType.RUNTIME_OBSERVATION
        ]
        self.assertEqual(len(obs_nodes), 1)

    def test_catches_parameter_domain_confusion_with_both_receipts(self) -> None:
        app = _FakeCanaryApp(leak_suggestion=False, confuse_ref_param=True)
        session = _make_session(app)
        report = run_canary_differential_verifier(
            session,
            self._routes(),
            ("admin", "alice"),
            profile_tiers={"admin": "privileged", "alice": "low_priv"},
            canary_marker="wfcanary112233",
        )
        self.assertEqual(len(report.findings), 1)
        f = report.findings[0]
        self.assertEqual(f.kind, "param_domain_confusion")
        self.assertEqual(len(f.receipt_ids), 2)
        self.assertIn("wfcanary112233", f.verbatim_quote)
        self.assertLessEqual(report.requests_sent, MAX_CANARY_VERIFIER_REQUESTS)

    def test_strict_request_budget_cap_enforced(self) -> None:
        app = _FakeCanaryApp(leak_suggestion=False, confuse_ref_param=False)
        session = _make_session(app)
        many_routes = [
            CanaryRouteTarget(
                method="GET",
                path=f"/api/r{i}/list",
                query_params=tuple(f"p{j}" for j in range(10)),
                is_search_or_list=True,
            )
            for i in range(25)
        ] + [
            CanaryRouteTarget(
                method="GET",
                path=f"/api/r{i}/{{id}}",
                path_params=("id",),
                query_params=tuple(f"aux{j}" for j in range(10)),
            )
            for i in range(25)
        ]
        report = run_canary_differential_verifier(
            session,
            many_routes,
            ("admin", "alice"),
            profile_tiers={"admin": "privileged", "alice": "low_priv"},
            max_requests=100,  # Must still be clamped to MAX_CANARY_VERIFIER_REQUESTS (40)
        )
        self.assertLessEqual(report.requests_sent, MAX_CANARY_VERIFIER_REQUESTS)
        self.assertLessEqual(app.calls, MAX_CANARY_VERIFIER_REQUESTS)

    def test_zero_false_positives_when_isolated(self) -> None:
        app = _FakeCanaryApp(leak_suggestion=False, confuse_ref_param=False)
        session = _make_session(app)
        report = run_canary_differential_verifier(
            session,
            self._routes(),
            ("admin", "alice"),
            profile_tiers={"admin": "privileged", "alice": "low_priv"},
            canary_marker="wfcanarydeadbe",
        )
        self.assertEqual(report.findings, ())
        self.assertLessEqual(report.requests_sent, MAX_CANARY_VERIFIER_REQUESTS)

    def test_passive_multi_resource_pairing_without_writes(self) -> None:
        app = _FakeCanaryApp(leak_suggestion=True, confuse_ref_param=True)
        app.items["item-001"] = {"id": "item-001", "title": "SecretQuarterReport"}
        session = _make_session(app)
        routes = [
            CanaryRouteTarget(method="GET", path="/api/empty/list", query_params=("search",), is_search_or_list=True),
            CanaryRouteTarget(method="GET", path="/api/item/list", query_params=("search",), is_search_or_list=True),
            CanaryRouteTarget(method="GET", path="/api/item/{id}", path_params=("id",), query_params=("ref",)),
        ]
        report = run_canary_differential_verifier(
            session,
            routes,
            ("admin", "alice"),
            profile_tiers={"admin": "privileged", "alice": "low_priv"},
            allow_seed_write=False,
        )
        kinds = {f.kind for f in report.findings}
        self.assertEqual(kinds, {"canary_response_leak", "param_domain_confusion"})
        self.assertLessEqual(report.requests_sent, MAX_CANARY_VERIFIER_REQUESTS)

    def test_redacted_placeholder_does_not_self_match_secret_token(self) -> None:
        from wallfacer.sandbox.canary_verifier import _extract_verbatim_quote

        text = '{"id":"1","username":"[REDACTED_SECRET]","ok":true}'
        self.assertEqual(_extract_verbatim_quote(text, "SECRET"), "")
        real = '{"suggestions":["secret"],"total":0}'
        self.assertIn("secret", _extract_verbatim_quote(real, "SECRET"))


if __name__ == "__main__":
    unittest.main()
