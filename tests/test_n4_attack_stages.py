"""N4-2: ATT&CK-aligned stage vocabulary and stage precondition metadata."""

from __future__ import annotations

import unittest

from wallfacer.models import (
    ATTACK_STAGE_MAPPING,
    AttackChain,
    AttackStageMapping,
    ControlGate,
    ControlLayer,
    GateVerdict,
    KillChainStage,
    stage_attack_metadata,
    stage_precondition_satisfied,
)

_LEGACY_STAGES = (
    "objective_impact",
    "lateral_movement",
    "edr_evasion",
    "persistence",
    "privilege_escalation",
    "initial_access",
    "waf_bypass",
    "perimeter_exposure",
)

_ATTACK_STAGES = (
    "execution",
    "credential_access",
    "discovery",
    "command_and_control",
    "collection_exfiltration",
)


class AttackStageVocabularyTests(unittest.TestCase):
    def test_legacy_stage_values_are_unchanged(self) -> None:
        for value in _LEGACY_STAGES:
            self.assertEqual(KillChainStage(value).value, value)

    def test_attack_stages_are_added_to_the_vocabulary(self) -> None:
        values = {stage.value for stage in KillChainStage}
        for value in _ATTACK_STAGES:
            self.assertIn(value, values)
        self.assertEqual(len(values), len(_LEGACY_STAGES) + len(_ATTACK_STAGES))

    def test_every_stage_has_an_attack_mapping(self) -> None:
        for stage in KillChainStage:
            self.assertIn(stage, ATTACK_STAGE_MAPPING)
            mapping = ATTACK_STAGE_MAPPING[stage]
            self.assertIsInstance(mapping, AttackStageMapping)
            self.assertTrue(mapping.tactic.strip())
            self.assertTrue(mapping.technique_hints)
            for technique in mapping.technique_hints:
                self.assertTrue(technique.startswith("T"))
                self.assertTrue(technique[1:].isdigit())

    def test_mapping_describes_attacker_progression_conditions(self) -> None:
        self.assertEqual(
            ATTACK_STAGE_MAPPING[KillChainStage.CREDENTIAL_ACCESS].precondition,
            ("execution",),
        )
        self.assertEqual(
            ATTACK_STAGE_MAPPING[KillChainStage.OBJECTIVE_IMPACT].precondition,
            ("collection_exfiltration",),
        )
        self.assertEqual(ATTACK_STAGE_MAPPING[KillChainStage.PERIMETER_EXPOSURE].precondition, ())

    def test_to_attack_round_trips_through_the_mapping(self) -> None:
        for stage in KillChainStage:
            self.assertEqual(stage.to_attack(), ATTACK_STAGE_MAPPING[stage])


class StagePriorityTests(unittest.TestCase):
    def test_default_priority_keeps_p1_to_p3_semantics(self) -> None:
        for stage in (
            KillChainStage.OBJECTIVE_IMPACT,
            KillChainStage.LATERAL_MOVEMENT,
            KillChainStage.EDR_EVASION,
            KillChainStage.COLLECTION_EXFILTRATION,
            KillChainStage.COMMAND_AND_CONTROL,
        ):
            self.assertEqual(stage.default_priority, 1, stage)
        for stage in (
            KillChainStage.PERSISTENCE,
            KillChainStage.PRIVILEGE_ESCALATION,
            KillChainStage.EXECUTION,
            KillChainStage.CREDENTIAL_ACCESS,
        ):
            self.assertEqual(stage.default_priority, 2, stage)
        for stage in (
            KillChainStage.INITIAL_ACCESS,
            KillChainStage.WAF_BYPASS,
            KillChainStage.PERIMETER_EXPOSURE,
            KillChainStage.DISCOVERY,
        ):
            self.assertEqual(stage.default_priority, 3, stage)

    def test_every_stage_resolves_a_priority(self) -> None:
        for stage in KillChainStage:
            self.assertIn(stage.default_priority, (1, 2, 3))


class StageAttackMetadataTests(unittest.TestCase):
    def test_metadata_dict_shape(self) -> None:
        payload = stage_attack_metadata(KillChainStage.CREDENTIAL_ACCESS)
        self.assertEqual(payload["tactic"], "credential-access")
        self.assertEqual(payload["technique_hints"], ["T1552", "T1528"])
        self.assertEqual(payload["precondition"], ["execution"])

    def test_metadata_accepts_a_raw_string_value(self) -> None:
        self.assertEqual(
            stage_attack_metadata("execution"),
            stage_attack_metadata(KillChainStage.EXECUTION),
        )

    def test_metadata_of_unknown_or_missing_stage_is_empty(self) -> None:
        self.assertEqual(stage_attack_metadata(None), {})
        self.assertEqual(stage_attack_metadata("not-a-stage"), {})

    def test_metadata_returns_a_fresh_dict(self) -> None:
        first = stage_attack_metadata(KillChainStage.PERSISTENCE)
        first["tactic"] = "tampered"
        self.assertEqual(
            stage_attack_metadata(KillChainStage.PERSISTENCE)["tactic"], "persistence"
        )


class StagePreconditionTests(unittest.TestCase):
    def test_stage_without_precondition_is_always_satisfied(self) -> None:
        self.assertTrue(stage_precondition_satisfied(KillChainStage.PERIMETER_EXPOSURE))
        self.assertTrue(
            stage_precondition_satisfied(KillChainStage.PERIMETER_EXPOSURE, available=[])
        )

    def test_precondition_requires_a_declared_predecessor(self) -> None:
        self.assertFalse(stage_precondition_satisfied(KillChainStage.CREDENTIAL_ACCESS))
        self.assertTrue(
            stage_precondition_satisfied(
                KillChainStage.CREDENTIAL_ACCESS, available=("execution",)
            )
        )
        self.assertTrue(
            stage_precondition_satisfied(
                KillChainStage.CREDENTIAL_ACCESS,
                available={KillChainStage.EXECUTION.value},
            )
        )

    def test_unknown_or_missing_stage_is_satisfied(self) -> None:
        self.assertTrue(stage_precondition_satisfied(None))
        self.assertTrue(stage_precondition_satisfied("not-a-stage"))

    def test_string_stage_is_accepted(self) -> None:
        self.assertFalse(stage_precondition_satisfied("objective_impact"))
        self.assertTrue(
            stage_precondition_satisfied(
                "objective_impact", available=["collection_exfiltration"]
            )
        )


class GateSerializationTests(unittest.TestCase):
    def test_cli_chain_serialization_carries_stage_attack_metadata(self) -> None:
        from wallfacer.workspace.runs import serialize_chain

        gate = ControlGate(
            gate_id="gate-1",
            layer=ControlLayer.WAF,
            description="WAF bypass reachable",
            verdict=GateVerdict.BYPASSED,
            stage=KillChainStage.WAF_BYPASS,
        )
        chain = AttackChain(
            chain_id="chain-1",
            target_node_id="svc",
            path_node_ids=["svc"],
            gates=[gate],
        )
        payload = serialize_chain(chain)
        stage_attack = payload["gates"][0]["stage_attack"]
        self.assertEqual(stage_attack["tactic"], "defense-evasion")
        self.assertEqual(stage_attack["precondition"], ["exposure_reachable"])

    def test_serialization_uses_the_gate_stage(self) -> None:
        from wallfacer.workspace.runs import serialize_chain

        gate = ControlGate(
            gate_id="gate-2",
            layer=ControlLayer.EDR,
            description="EDR evasion",
            verdict=GateVerdict.BYPASSED,
            stage=KillChainStage.EDR_EVASION,
        )
        chain = AttackChain(
            chain_id="chain-2",
            target_node_id="svc",
            path_node_ids=["svc"],
            gates=[gate],
        )
        payload = serialize_chain(chain)
        self.assertEqual(payload["gates"][0]["stage"], "edr_evasion")
        self.assertEqual(
            payload["gates"][0]["stage_attack"],
            stage_attack_metadata(KillChainStage.EDR_EVASION),
        )


if __name__ == "__main__":
    unittest.main()
