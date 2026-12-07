"""Minimal-cost remediation planner and proof-of-closure regression orchestrator."""

from __future__ import annotations

from wallfacer.models import (
    AttackChain,
    ControlLayer,
    GateVerdict,
    KillChainStage,
    ProofOfClosureResult,
    RemediationOption,
    VulnType,
)
from wallfacer.sandbox import VerificationSandbox
from wallfacer.vulns import normalize_vuln_type

_VULN_MODSEC_OPERATOR: dict[str, str] = {
    VulnType.SQLI.value: "@detectSQLi",
    VulnType.XSS.value: "@detectXSS",
}

_COST_ORDER = {"low": 0, "medium": 1, "high": 2}
_TIME_ORDER = {"minutes": 0, "hours": 1, "days": 2}
_ACTION_TIEBREAK = {
    "waf_virtual_patch": 0,
    "sg_tighten": 1,
    "edr_policy_harden": 2,
    "code_patch": 3,
    "baseline_harden": 4,
    "iam_least_privilege": 5,
}


class MinimalCostClosurePlanner:
    """Rank cross-layer fixes by cost/speed and verify breakage inside a sandbox."""

    def plan_remediations(self, chain: AttackChain) -> list[RemediationOption]:
        """Propose and rank minimal-cost remediations for open gates in ``chain``."""
        raw_entry = chain.exploit_hypothesis.entry_point if chain.exploit_hypothesis else "/"
        entry_point = raw_entry.replace("\r", " ").replace("\n", " ")
        escaped_entry = entry_point.replace("\\", "\\\\").replace('"', '\\"')
        vuln_type = normalize_vuln_type(
            chain.exploit_hypothesis.vuln_type if chain.exploit_hypothesis else ""
        )
        modsec_op = _VULN_MODSEC_OPERATOR.get(vuln_type, "@rx .*")
        by_key: dict[tuple[str, KillChainStage | None], RemediationOption] = {}

        for gate in chain.ordered_gates():
            if gate.verdict not in (GateVerdict.BYPASSED, GateVerdict.PARTIAL, GateVerdict.UNKNOWN):
                continue

            if gate.stage == KillChainStage.WAF_BYPASS:
                if gate.node_id is not None:
                    opt = RemediationOption(
                        layer=ControlLayer.WAF,
                        title=f"Deploy normalized WAF virtual patch on {entry_point}",
                        action_type="waf_virtual_patch",
                        estimated_cost="low",
                        patch_preview=(
                            f'SecRule REQUEST_URI "@beginsWith {escaped_entry}" '
                            '"id:99001,phase:2,deny,status:403,t:urlDecodeUni,t:jsDecode,chain"\n'
                            f'SecRule ARGS "{modsec_op}" "t:none"'
                        ),
                        target_stage=KillChainStage.WAF_BYPASS,
                        time_to_apply="minutes",
                    )
                else:
                    opt = RemediationOption(
                        layer=ControlLayer.CLOUD,
                        title=f"Block WAF-bypass ingress and restrict {entry_point} to WAF/ALB SG",
                        action_type="sg_tighten",
                        estimated_cost="low",
                        patch_preview=(
                            'resource "aws_security_group_rule" "enforce_waf_only" {\n'
                            '  type = "ingress"\n'
                            '  source_security_group_id = aws_security_group.waf_alb.id\n'
                            "}"
                        ),
                        target_stage=KillChainStage.WAF_BYPASS,
                        time_to_apply="minutes",
                    )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage in (KillChainStage.PERIMETER_EXPOSURE, KillChainStage.PERSISTENCE):
                opt = RemediationOption(
                    layer=ControlLayer.CLOUD,
                    title="Tighten security group ingress/egress boundaries",
                    action_type="sg_tighten",
                    estimated_cost="low",
                    patch_preview=(
                        'resource "aws_security_group_rule" "restrict_cidr" {\n'
                        '  cidr_blocks = ["10.0.0.0/24"]\n'
                        "}"
                    ),
                    target_stage=gate.stage,
                    time_to_apply="minutes",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.EDR_EVASION:
                opt = RemediationOption(
                    layer=ControlLayer.EDR,
                    title="Switch EDR runtime policy from detect_only to block",
                    action_type="edr_policy_harden",
                    estimated_cost="medium",
                    patch_preview='{"policy_mode": "block", "prevent_shell_spawn": true}',
                    target_stage=KillChainStage.EDR_EVASION,
                    time_to_apply="minutes",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.INITIAL_ACCESS:
                opt = RemediationOption(
                    layer=ControlLayer.CODE,
                    title=f"Enforce auth middleware and parameterized sink on {entry_point}",
                    action_type="code_patch",
                    estimated_cost="medium",
                    patch_preview=(
                        "@require_auth\n"
                        f"# Replace string formatting on {chain.target_node_id} with parameterized binding"
                    ),
                    target_stage=KillChainStage.INITIAL_ACCESS,
                    time_to_apply="hours",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.PRIVILEGE_ESCALATION:
                opt = RemediationOption(
                    layer=ControlLayer.HOST,
                    title="Remediate container privilege escalation and enforce IMDSv2",
                    action_type="baseline_harden",
                    estimated_cost="medium",
                    patch_preview="securityContext:\n  privileged: false\n  readOnlyRootFilesystem: true",
                    target_stage=KillChainStage.PRIVILEGE_ESCALATION,
                    time_to_apply="hours",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage in (KillChainStage.LATERAL_MOVEMENT, KillChainStage.OBJECTIVE_IMPACT):
                opt = RemediationOption(
                    layer=ControlLayer.IDENTITY,
                    title="Constrain workload IAM role to least-privilege read scope",
                    action_type="iam_least_privilege",
                    estimated_cost="high",
                    patch_preview='{"Effect": "Deny", "Action": "rds-data:*", "Resource": "*"}',
                    target_stage=gate.stage,
                    time_to_apply="hours",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

        options = sorted(
            by_key.values(),
            key=lambda o: (
                _COST_ORDER.get(o.estimated_cost, 99),
                _TIME_ORDER.get(o.time_to_apply, 99),
                _ACTION_TIEBREAK.get(o.action_type, 99),
                o.action_type,
            ),
        )
        chain.remediations = list(options)
        return options

    def close_chain(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
        sandbox: VerificationSandbox,
    ) -> ProofOfClosureResult:
        """Verify ``remediation`` inside ``sandbox`` and mark ``chain`` CLOSED upon proof."""
        proof = sandbox.verify_closure(chain, remediation)
        replay = proof.replay_result
        verified_safe = (
            proof.closed
            and proof.chain_id == chain.chain_id
            and replay is not None
            and replay.probe_executed
            and (replay.waf_blocked or not replay.sink_triggered)
        )
        if verified_safe:
            if remediation not in chain.remediations:
                chain.remediations.append(remediation)
            chain.mark_closed(list(proof.evidences))
        return proof


__all__ = ["MinimalCostClosurePlanner"]
