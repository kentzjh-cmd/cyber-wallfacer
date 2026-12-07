"""Unit tests for white-box sibling-field synthesis, probe-free live sandbox, and CLI flags."""

from __future__ import annotations

import json
import re
import unittest
from urllib.parse import parse_qs

from wallfacer.cli.app import _build_parser
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    EdrProfile,
    EntryContract,
    SinkCriteria,
    VerificationConfig,
    VerificationContext,
    WafProfile,
    WorkspaceConfig,
)
from wallfacer.sandbox.factory import build_workspace_sandbox
from wallfacer.sandbox.live import (
    LiveHttpSandbox,
    LiveProbeProfile,
    UnsafeTargetURLError,
    synthesize_live_probe,
)


def _login_context(hints: tuple[str, ...] = ("body:email", "body:password")) -> VerificationContext:
    return VerificationContext(
        chain_id="p1:sink:login:1",
        project_id="p1",
        entry=EntryContract(
            endpoint_node_id="ep:post:/rest/user/login",
            allowed_methods=("POST",),
            backend_path="/rest/user/login",
            external_path="/rest/user/login",
            parameter_hints=hints,
        ),
        waf=WafProfile(),
        edr=EdrProfile(),
        sink=SinkCriteria(
            sink_node_id="sink:login",
            vuln_type="SQLi",
            file="routes/login.ts",
            line=34,
            expected_indicator="sink_execution_canary",
        ),
    )


class DynamicProbeSynthesisTests(unittest.TestCase):
    def test_auth_sqli_populates_sibling_body_fields_and_comment_payload(self) -> None:
        profile = LiveProbeProfile(
            profile_id="dyn",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            allow_synthesis=True,
        )
        res = synthesize_live_probe(context=_login_context(), profile=profile)
        self.assertIsNotNone(res.probe)
        assert res.probe is not None
        self.assertEqual(res.probe.method, "POST")
        parsed = parse_qs(res.probe.body or "")
        self.assertEqual(parsed.get("email"), ["' OR '1'='1'--"])
        self.assertEqual(parsed.get("password"), ["wallfacer_probe"])
        pattern = re.compile(str(res.probe.sink["value"]))
        self.assertIsNotNone(
            pattern.search('{"authentication":{"token":"eyJabc","bid":1}}')
        )

    def test_json_sibling_fields_populated_when_json_carrier_chosen(self) -> None:
        profile = LiveProbeProfile(
            profile_id="dyn",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            allow_synthesis=True,
        )
        ctx = _login_context(hints=("json:email", "json:password"))
        res = synthesize_live_probe(context=ctx, profile=profile)
        assert res.probe is not None
        body = json.loads(res.probe.body or "{}")
        self.assertEqual(body["email"], "' OR '1'='1'--")
        self.assertEqual(body["password"], "wallfacer_probe")

    def test_probe_free_factory_builds_live_sandbox_from_urls(self) -> None:
        ws = WorkspaceConfig(
            project_id="dyn-lab",
            name="Dynamic Lab",
            root_dir=".",
            verification=VerificationConfig(
                sandbox="live",
                probe_profile="",
                options={
                    "waf_base_url": "http://127.0.0.1:8080",
                    "target_base_url": "http://127.0.0.1:18080",
                    "waf_host_header": "juice.lab.local",
                },
            ),
        )
        sb = build_workspace_sandbox(SecurityGraph(), ws)
        self.assertIsInstance(sb, LiveHttpSandbox)
        assert isinstance(sb, LiveHttpSandbox)
        self.assertTrue(sb.allow_synthesis)
        self.assertEqual(sb.profile.waf_host_header, "juice.lab.local")

    def test_probe_free_factory_blocks_non_loopback_without_allow_remote(self) -> None:
        ws = WorkspaceConfig(
            project_id="dyn-lab",
            name="Dynamic Lab",
            root_dir=".",
            verification=VerificationConfig(
                sandbox="live",
                probe_profile="",
                options={
                    "waf_base_url": "https://waf.example.com",
                    "target_base_url": "http://127.0.0.1:18080",
                },
            ),
        )
        with self.assertRaises(UnsafeTargetURLError):
            build_workspace_sandbox(SecurityGraph(), ws)

    def test_cli_allow_synthesis_flag_defaults_none_and_accepts_true(self) -> None:
        parser = _build_parser()
        args_default = parser.parse_args(["run", "--workspace", "examples/juice-shop-lab"])
        self.assertIsNone(args_default.allow_synthesis)
        args_set = parser.parse_args(
            ["run", "--workspace", "examples/juice-shop-lab", "--allow-synthesis"]
        )
        self.assertTrue(args_set.allow_synthesis)
        ver_set = parser.parse_args(
            ["verify", "--workspace", "examples/juice-shop-lab", "--allow-synthesis"]
        )
        self.assertTrue(ver_set.allow_synthesis)


if __name__ == "__main__":
    unittest.main()
