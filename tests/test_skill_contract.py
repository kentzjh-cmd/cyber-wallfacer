"""Machine-checked skill and internal playbook contract tests (M13-3)."""

from __future__ import annotations

import re
import shlex
import unittest
from pathlib import Path

from wallfacer.cli.app import _build_parser
from wallfacer.cli.mcp_server import TOOL_DEFINITIONS as MCP_TOOLS
from wallfacer.deduction.cve_verifier import CveAssessment, build_cve_verification_intents
from wallfacer.playbooks import (
    CveVerificationIntent,
    PlaybookContract,
    default_playbooks,
    load_packaged_playbooks,
    parse_skill_contracts,
    validate_skill_contract,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_MD = REPO_ROOT / "skills" / "wallfacer" / "SKILL.md"
PACKAGED_SKILL_MD = REPO_ROOT / "src" / "wallfacer" / "playbooks" / "SKILL.md"


class SkillContractTests(unittest.TestCase):
    """Enforce parity between skills/wallfacer/SKILL.md, internal playbooks, and domain models."""

    def test_packaged_skill_md_matches_repo_skill_md(self) -> None:
        self.assertTrue(PACKAGED_SKILL_MD.is_file(), "Packaged SKILL.md must exist in wallfacer.playbooks")
        self.assertEqual(
            PACKAGED_SKILL_MD.read_text(encoding="utf-8"),
            SKILL_MD.read_text(encoding="utf-8"),
            "src/wallfacer/playbooks/SKILL.md must stay byte-identical to skills/wallfacer/SKILL.md",
        )

    def test_skill_md_contracts_are_valid_and_match_mcp_tools(self) -> None:
        text = SKILL_MD.read_text(encoding="utf-8")
        contracts = parse_skill_contracts(text)
        self.assertGreaterEqual(len(contracts), 1)
        available_mcp = {str(tool["name"]) for tool in MCP_TOOLS}
        for contract in contracts:
            errors = validate_skill_contract(
                contract,
                available_mcp_tools=available_mcp,
                max_sandbox_tier="live",
            )
            self.assertEqual(errors, [], f"Contract errors for {contract.name}: {errors}")
            self.assertEqual(set(contract.mcp_tools), available_mcp)

    def test_skill_md_documents_valid_cli_subcommands(self) -> None:
        text = SKILL_MD.read_text(encoding="utf-8")
        for token in (
            "twin",
            "wallfacer doctor",
            "wallfacer lab",
            "wallfacer source",
            "wallfacer serve",
        ):
            self.assertIn(token, text)
        parser = _build_parser()
        cli_lines = re.findall(r"^\s*wallfacer\s+(.+)$", text, flags=re.MULTILINE)
        self.assertGreaterEqual(len(cli_lines), 6)
        for line in cli_lines:
            cmd = line.split(">", 1)[0].strip()
            argv = shlex.split(cmd)
            parsed = parser.parse_args(argv)
            self.assertIsNotNone(parsed)

    def test_internal_playbooks_pass_contract_validation(self) -> None:
        available_mcp = {str(tool["name"]) for tool in MCP_TOOLS}
        playbooks = default_playbooks()
        self.assertEqual(playbooks, load_packaged_playbooks())
        self.assertGreaterEqual(len(playbooks), 1)
        for pb in playbooks:
            errors = validate_skill_contract(
                pb.contract,
                available_mcp_tools=available_mcp,
                max_sandbox_tier="live",
            )
            self.assertEqual(errors, [])

    def test_contract_validator_rejects_bad_vuln_gate_tier_and_mcp_tool(self) -> None:
        bad = PlaybookContract(
            name="bad_contract",
            covers_vuln_types=("not_a_vuln",),
            touches_gates=("not_a_gate",),
            verification_ceiling="live",
            mcp_tools=("wallfacer_nonexistent",),
            non_destructive_only=False,
        )
        errors = validate_skill_contract(
            bad,
            available_mcp_tools={"wallfacer_run_pipeline"},
            max_sandbox_tier="twin",
        )
        self.assertEqual(len(errors), 5)

    def test_cve_verifier_emits_non_destructive_intents(self) -> None:
        assessment = CveAssessment(
            cve_node_id="vuln-1",
            cve_id="CVE-2024-0001",
            package_name="requests",
            installed_version="2.31.0",
            fixed_version="2.32.0",
            severity="HIGH",
            category="dependency",
            workload_node_id="svc-api",
            exposed=True,
            reachability_status="reachable_in_code",
            preconditions_met=("imported",),
            mitigations=(),
            evidences=(),
        )
        intents = build_cve_verification_intents([assessment])
        self.assertEqual(len(intents), 2)
        self.assertTrue(all(isinstance(i, CveVerificationIntent) for i in intents))
        self.assertEqual(
            {i.intent_kind for i in intents if isinstance(i, CveVerificationIntent)},
            {"cve_call_chain", "cve_mitigation"},
        )
        for intent in intents:
            assert isinstance(intent, CveVerificationIntent)
            self.assertTrue(intent.parameters.get("non_destructive"))


if __name__ == "__main__":
    unittest.main()
