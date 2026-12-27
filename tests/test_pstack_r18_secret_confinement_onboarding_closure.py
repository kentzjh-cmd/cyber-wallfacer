"""Regression tests for pstack Round 18: secret hygiene parity, path confinement, onboarding & closure."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorMode,
    ConnectorStatus,
    ControlLayer,
    DataSourceConfig,
    ImpactLevel,
    ProofOfClosureResult,
    Reachability,
    RemediationOption,
    WorkspaceConfig,
)
from wallfacer.sandbox.live import LiveHttpSandbox
from wallfacer.service.onboarding import (
    check_workspace_readiness,
    init_guided_workspace,
    run_guided_onboarding,
)
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager, validate_workspace_manifest


class TestSecretHygieneParity(unittest.TestCase):
    def test_schema_rejects_passwd_hyphenated_keys_list_values_and_nested_secret_env_keys(
        self,
    ) -> None:
        manifest = {
            "project_id": "sec-r18",
            "name": "Sec R18",
            "sources": [
                {
                    "source_id": "src-code",
                    "layer": "code",
                    "provider": "code",
                    "mode": "offline_snapshot",
                    "location": "repos/app",
                    "secret_env_keys": ["VALID_TOKEN_ENV"],
                    "options": {
                        "passwd": "literal-password",
                        "api-key": "literal-apikey",
                        "private-key": "literal-privkey",
                        "api_keys": ["literal-123"],
                        "secret_env_keys": ["MISPLACED_ENV"],
                    },
                }
            ],
            "verification": {
                "sandbox": "local_rule",
                "options": {
                    "secret_env_keys": ["ALSO_MISPLACED"],
                    "headers": {
                        "Authorization": "Bearer ${API_TOKEN}",
                    },
                },
            },
        }
        result = validate_workspace_manifest(manifest)
        self.assertFalse(result.valid)
        flagged_paths = {issue.field_path for issue in result.issues if issue.severity == "error"}
        self.assertIn("$.sources[0].options.passwd", flagged_paths)
        self.assertIn("$.sources[0].options.api-key", flagged_paths)
        self.assertIn("$.sources[0].options.private-key", flagged_paths)
        self.assertIn("$.sources[0].options.api_keys", flagged_paths)
        self.assertIn("$.sources[0].options.secret_env_keys", flagged_paths)
        self.assertIn("$.verification.options.secret_env_keys", flagged_paths)
        # Legitimate top-level secret_env_keys and Bearer ${ENV_VAR} placeholder must pass.
        self.assertNotIn("$.sources[0].secret_env_keys", flagged_paths)
        self.assertNotIn("$.verification.options.headers.Authorization", flagged_paths)

    def test_manager_rejects_plaintext_token_in_options_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            (root / "wallfacer.yaml").write_text(
                json.dumps(
                    {
                        "project_id": "tok-leak",
                        "name": "Tok Leak",
                        "sources": [
                            {
                                "source_id": "src-api",
                                "layer": "waf",
                                "provider": "safeline",
                                "mode": "online_readonly",
                                "location": "https://waf.example.invalid",
                                "options": {
                                    "headers": {
                                        "Authorization": "Bearer supersecrettokenvalue",
                                    }
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            manager = LocalWorkspaceManager()
            with self.assertRaises(ValueError) as ctx:
                manager.load_workspace(root)
            self.assertNotIn("supersecrettokenvalue", str(ctx.exception))


class TestWorkspacePathConfinement(unittest.TestCase):
    def test_sync_rejects_relative_and_symlink_escape_while_check_sources_marks_error(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (outside / "secret.py").write_text("x = 1\n", encoding="utf-8")

            root = Path(tmp) / "ws"
            root.mkdir()
            repos = root / "repos"
            repos.mkdir()
            escape_link = repos / "link"
            escape_link.symlink_to(outside)

            manager = LocalWorkspaceManager()
            ws_rel = WorkspaceConfig(
                project_id="esc-rel",
                name="Esc Rel",
                root_dir=str(root),
                sources=[
                    DataSourceConfig(
                        source_id="src-esc",
                        layer=ControlLayer.CODE,
                        provider="code",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="../outside",
                    )
                ],
            )
            statuses = manager.check_sources(ws_rel, persist=False)
            self.assertEqual(statuses["src-esc"], ConnectorStatus.ERROR)
            with self.assertRaises(ValueError):
                manager.sync_sources(ws_rel, SecurityGraph(), persist=False)

            ws_link = WorkspaceConfig(
                project_id="esc-link",
                name="Esc Link",
                root_dir=str(root),
                repo_paths=("repos/link",),
                sources=[
                    DataSourceConfig(
                        source_id="src-link",
                        layer=ControlLayer.CODE,
                        provider="code",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="repos/link",
                    )
                ],
            )
            link_statuses = manager.check_sources(ws_link, persist=False)
            self.assertEqual(link_statuses["src-link"], ConnectorStatus.ERROR)
            with self.assertRaises(ValueError):
                manager.sync_sources(ws_link, SecurityGraph(), persist=False)


class TestOnboardingResilience(unittest.TestCase):
    def test_init_guided_workspace_binds_explicit_repo_path_for_non_default_language(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            custom = root / "repos" / "custom_lang"
            custom.mkdir(parents=True)
            (custom / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

            manager = LocalWorkspaceManager()
            init_guided_workspace(
                manager,
                root,
                project_id="rust-ws",
                repo_paths=["repos/custom_lang"],
            )
            readiness = check_workspace_readiness(manager, root, check_sources=False)
            self.assertEqual(readiness["layers"]["code"]["status"], "configured")
            self.assertTrue(readiness["ready"])

    def test_check_readiness_returns_not_ready_instead_of_raising_on_bad_manifest(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            (root / "wallfacer.yaml").write_text(
                json.dumps(
                    {
                        "project_id": "bad-ws",
                        "name": "Bad WS",
                        "sources": [
                            {
                                "source_id": "src-code",
                                "layer": "code",
                                "provider": "code",
                                "mode": "offline_snapshot",
                                "location": "repos/app",
                                "options": {"password": "plain-password-123"},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            manager = LocalWorkspaceManager()
            readiness = check_workspace_readiness(manager, root, check_sources=False)
            self.assertFalse(readiness["ready"])
            self.assertFalse(readiness["manifest_validation"]["valid"])
            self.assertTrue(readiness["next_steps"])

    def test_check_readiness_rejects_escaping_probe_profile_without_auth_test(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            root = Path(tmp) / "ws"
            app = root / "repos" / "app"
            app.mkdir(parents=True)
            (app / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "wallfacer.yaml").write_text(
                json.dumps(
                    {
                        "project_id": "escape-prof",
                        "name": "Escape Prof",
                        "sources": [
                            {
                                "source_id": "src-code",
                                "layer": "code",
                                "provider": "code",
                                "mode": "offline_snapshot",
                                "location": "repos/app",
                            }
                        ],
                        "verification": {
                            "sandbox": "local_rule",
                            "probe_profile": "../outside.json",
                        },
                    }
                ),
                encoding="utf-8",
            )
            manager = LocalWorkspaceManager()
            readiness = check_workspace_readiness(
                manager, root, check_sources=False, test_auth_profiles=False
            )
            self.assertFalse(readiness["ready"])
            self.assertTrue(
                any("probe_profile" in step for step in readiness["next_steps"]),
                readiness["next_steps"],
            )

    def test_run_guided_onboarding_rejects_unsupported_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            manager = LocalWorkspaceManager()
            with self.assertRaises(ValueError):
                run_guided_onboarding(manager, root, sandbox="bogus_sandbox")


class TestLiveClosureOptionSelection(unittest.TestCase):
    def test_close_chains_uses_select_remediation_option_on_live_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceConfig(
                project_id="live-close",
                name="Live Close",
                root_dir=tmp,
            )
            store = SecurityGraph()
            chain = AttackChain(
                chain_id="chain-1",
                project_id="live-close",
                target_node_id="db:prod",
                path_node_ids=["ep:login", "db:prod"],
                status=ChainStatus.EXPLOITABLE,
                reachability=Reachability.REACHABLE,
                impact_level=ImpactLevel.HIGH,
            )
            store.save_chain(chain)

            advisory_opt = RemediationOption(
                layer=ControlLayer.CLOUD,
                title="Tighten IAM",
                action_type="iam_least_privilege",
                estimated_cost="medium",
            )
            closable_opt = RemediationOption(
                layer=ControlLayer.WAF,
                title="Deploy WAF rule",
                action_type="waf_virtual_patch",
                estimated_cost="low",
            )
            self.assertTrue(advisory_opt.advisory)
            self.assertFalse(advisory_opt.closable)
            self.assertTrue(closable_opt.closable)

            service = WorkspacePipelineService(LocalWorkspaceManager())
            live_sandbox = mock.create_autospec(LiveHttpSandbox, instance=True)
            chosen: list[RemediationOption] = []

            def fake_close(
                _chain: AttackChain,
                opt: RemediationOption,
                _closer: object,
            ) -> ProofOfClosureResult:
                chosen.append(opt)
                return ProofOfClosureResult(
                    chain_id=_chain.chain_id,
                    remediation=opt,
                    closed=True,
                )

            with (
                mock.patch.object(
                    service.planner,
                    "plan_remediations",
                    return_value=[advisory_opt, closable_opt],
                ),
                mock.patch.object(service.planner, "close_chain", side_effect=fake_close),
            ):
                _selected, proofs = service.close_chains(
                    ws,
                    store,
                    [chain],
                    apply_sandbox=True,
                    sandbox=live_sandbox,
                )

            self.assertEqual(len(chosen), 1)
            self.assertEqual(chosen[0].action_type, "waf_virtual_patch")
            self.assertEqual(len(proofs), 1)


if __name__ == "__main__":
    unittest.main()
