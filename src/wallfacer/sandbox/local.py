"""Deterministic local rule sandbox and isolated dual-container Compose generator."""

from __future__ import annotations

import codecs
import re
import threading
import urllib.parse
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.guardrails import (
    Redactor,
    RegexRedactor,
    enforce_verdict_evidence,
)
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    ProofOfClosureResult,
    RelationType,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    SecurityNode,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    WorkspaceConfig,
)
from wallfacer.sandbox.payload import apply_payload_encoding, canonical_payload_match

_UNICODE_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}|%u[0-9a-fA-F]{4}")
_URL_ESCAPE_RE = re.compile(r"%[0-9a-fA-F]{2}")
_DOUBLE_URL_ESCAPE_RE = re.compile(r"%25[0-9a-fA-F]{2}")
_BENIGN_CONTROL_PAYLOAD = "benign_control_probe"
_MODSEC_RX_RE = re.compile(r'"@rx\s+([^"]+)"|@rx\s+([^\s"]+)')


def _decode_payload_variants(payload: str) -> str:
    decoded = urllib.parse.unquote(payload)
    if "\\u" in decoded:
        try:
            decoded = codecs.decode(decoded, "unicode_escape")
        except UnicodeDecodeError:
            pass
    return decoded


def _rule_matches_vuln(rule: SecurityNode, vuln_type: str) -> bool:
    vt = vuln_type.lower()
    tags = " ".join(str(t) for t in rule.attributes.get("tags", [])).lower()
    msg = str(rule.attributes.get("msg", "")).lower()
    op = str(rule.attributes.get("operator", "")).lower()
    haystack = f"{tags} {msg} {op}"
    if "sql" in vt:
        return "sql" in haystack or "sqli" in haystack
    if "ssrf" in vt:
        return "ssrf" in haystack or "169.254" in haystack
    if "cmd" in vt or "command" in vt:
        return "rce" in haystack or "command" in haystack or "exec" in haystack
    if "traversal" in vt or "path" in vt:
        return "lfi" in haystack or "traversal" in haystack or ".." in haystack
    return vt in haystack


def _parse_remediation_override(raw: Any) -> RemediationOption | None:
    if isinstance(raw, RemediationOption):
        return raw
    if not isinstance(raw, dict):
        return None
    try:
        layer = ControlLayer(str(raw["layer"]).strip())
        title = str(raw["title"]).strip()
        action_type = str(raw["action_type"]).strip()
        target_raw = raw.get("target_stage")
        target_stage = KillChainStage(str(target_raw).strip()) if target_raw else None
        return RemediationOption(
            layer=layer,
            title=title,
            action_type=action_type,
            estimated_cost=str(raw.get("estimated_cost", "medium")),
            patch_preview=str(raw.get("patch_preview", "")),
            target_stage=target_stage,
            time_to_apply=str(raw.get("time_to_apply", "minutes")),
        )
    except (KeyError, TypeError, ValueError):
        return None


def _apply_probe_overrides(
    hypothesis: ExploitHypothesis | None,
    overrides: dict[str, Any],
) -> tuple[ExploitHypothesis | None, dict[str, str], str]:
    raw_headers = overrides.get("headers")
    headers: dict[str, str] = (
        {str(k): str(v) for k, v in raw_headers.items()}
        if isinstance(raw_headers, dict)
        else {}
    )
    encoding = str(overrides.get("encoding") or "").strip().lower()
    has_hyp_override = any(k in overrides for k in ("payload", "entry_point", "vuln_type", "vector"))
    if hypothesis is None and not has_hyp_override and not encoding:
        return None, headers, encoding

    vuln_type = str(
        overrides.get("vuln_type") or (hypothesis.vuln_type if hypothesis else "SQLi")
    )
    entry_point = str(
        overrides.get("entry_point") or (hypothesis.entry_point if hypothesis else "/")
    )
    vector = str(
        overrides.get("vector")
        or (hypothesis.vector if hypothesis else f"HTTP probe to {entry_point}")
    )
    payload = str(
        overrides["payload"]
        if "payload" in overrides
        else (hypothesis.minimal_payload if hypothesis else "")
    )
    payload = apply_payload_encoding(payload, encoding)

    expected_indicator = str(
        overrides.get("expected_indicator")
        or (hypothesis.expected_indicator if hypothesis else "sink_execution_canary")
    )
    return (
        ExploitHypothesis(
            vuln_type=vuln_type,
            vector=vector,
            entry_point=entry_point,
            minimal_payload=payload,
            expected_indicator=expected_indicator,
        ),
        headers,
        encoding,
    )


def _sanitize_yaml_comment(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text).strip()


def generate_sandbox_compose(workspace: WorkspaceConfig, chain: AttackChain) -> str:
    """Render an isolated ``internal: true`` dual-container Docker Compose template."""
    safe_chain = re.sub(r"[^a-zA-Z0-9_-]", "-", chain.chain_id)
    entry_point = chain.exploit_hypothesis.entry_point if chain.exploit_hypothesis else "/"
    comment_proj = _sanitize_yaml_comment(workspace.project_id)
    comment_chain = _sanitize_yaml_comment(chain.chain_id)
    comment_entry = _sanitize_yaml_comment(entry_point)
    return (
        "# Isolated dual-container verification sandbox generated by Cyber Wallfacer\n"
        f"# Project: {comment_proj} | Chain: {comment_chain} | Entry: {comment_entry}\n"
        "services:\n"
        "  waf-proxy:\n"
        "    image: owasp/modsecurity-crs:nginx\n"
        f"    container_name: wallfacer-waf-{safe_chain[:32]}\n"
        "    environment:\n"
        "      BACKEND: http://target-app:8000\n"
        "    volumes:\n"
        "      - ../sources/waf:/etc/modsecurity.d/wallfacer-rules:ro\n"
        "      - ./patches:/etc/modsecurity.d/virtual-patches:ro\n"
        "    networks:\n"
        "      - wallfacer-sandbox-net\n"
        "    depends_on:\n"
        "      - target-app\n\n"
        "  target-app:\n"
        "    build:\n"
        "      context: ../repos\n"
        f"    container_name: wallfacer-app-{safe_chain[:32]}\n"
        "    environment:\n"
        "      CANARY_IMDS_URL: http://canary-imds:8080\n"
        "    networks:\n"
        "      - wallfacer-sandbox-net\n"
        "    depends_on:\n"
        "      - canary-imds\n\n"
        "  canary-imds:\n"
        "    image: python:3.12-alpine\n"
        f"    container_name: wallfacer-canary-{safe_chain[:32]}\n"
        "    command: [\"python\", \"-m\", \"http.server\", \"8080\"]\n"
        "    networks:\n"
        "      - wallfacer-sandbox-net\n\n"
        "networks:\n"
        "  wallfacer-sandbox-net:\n"
        "    driver: bridge\n"
        "    internal: true\n"
    )


class LocalRuleSandbox:
    """Zero-dependency deterministic evaluator simulating WAF transforms, target sinks, and patches."""

    SANDBOX_TIER: SandboxTier = SandboxTier.RULE
    SANDBOX_BACKEND: str = "rule"
    SUPPORTED_STAGES: frozenset[KillChainStage] = frozenset(
        {KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS}
    )

    def __init__(
        self,
        store: GraphStore,
        project_id: str = "default",
        redactor: Redactor | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._lock = threading.RLock()
        self._chain_overlays: dict[str, list[RemediationOption]] = {}

    @property
    def supported_stages(self) -> frozenset[KillChainStage]:
        """Return Kill Chain stages deterministically evaluable by LocalRuleSandbox."""
        return self.SUPPORTED_STAGES

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        """Replay minimal probes for ``gate`` inside the local rule sandbox.

        Per S5-3, non-empirical tiers (L0 ``rule`` and L1 ``twin``) MUST NOT
        emit ``VerificationLevel.SANDBOX_CONFIRMED``.
        """
        replay = self.replay_chain(chain)
        if gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED:
            gate.verification_level = VerificationLevel.STATIC_ANALYSIS
        gate.verdict = (
            GateVerdict.BLOCKED
            if (replay.waf_blocked or not replay.sink_triggered)
            else GateVerdict.BYPASSED
        )
        gate.evidences.extend(replay.evidences)
        enforce_verdict_evidence(gate)
        chain.refresh_status()
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        """Evaluate WAF rules, parser transforms, and applied sandbox patches for ``chain``."""
        return self._replay_with_hypothesis(chain, chain.exploit_hypothesis)

    def replay_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: threading.Event | None = None,
    ) -> ExecutionObservation:
        """Execute a task-scoped probe without mutating ``chain.exploit_hypothesis``."""
        if cancel_event is not None and cancel_event.is_set():
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={
                    "cancelled": True,
                    "stage": task.stage.value,
                    "sandbox_tier": self.SANDBOX_TIER.value,
                },
                error_message="Verification task cancelled before execution.",
                evidences=(
                    Evidence(
                        source="rule:local-rule-sandbox",
                        location=f"task:{task.task_id}",
                        summary="Task cancelled via cooperative cancel_event before replay",
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        overrides = dict(task.probe_overrides) if task.probe_overrides else {}
        effective_hypothesis, headers, encoding = _apply_probe_overrides(
            task.hypothesis or chain.exploit_hypothesis,
            overrides,
        )
        entry_point = effective_hypothesis.entry_point if effective_hypothesis else "/"
        vuln_type = effective_hypothesis.vuln_type if effective_hypothesis else "SQLi"
        payload = effective_hypothesis.minimal_payload if effective_hypothesis else ""
        redacted_headers = self._redactor.redact_mapping(headers)
        redacted_payload = self._redactor.redact_text(payload)
        canonical_hypothesis = chain.exploit_hypothesis
        canonical_match = canonical_payload_match(
            payload,
            canonical_hypothesis.minimal_payload if canonical_hypothesis else None,
            encoding,
        )

        if task.kind == VerificationTaskKind.CLOSURE_REGRESSION:
            remediation = _parse_remediation_override(overrides.get("remediation"))
            if remediation is None:
                return ExecutionObservation(
                    task_id=task.task_id,
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    outcome=ObservationOutcome.INCONCLUSIVE,
                    runtime_artifacts={
                        "reason": "missing_remediation_override",
                        "headers": redacted_headers,
                        "encoding": encoding,
                        "sandbox_tier": self.SANDBOX_TIER.value,
                    },
                    error_message="CLOSURE_REGRESSION task missing valid remediation override.",
                    evidences=(
                        Evidence(
                            source="rule:local-rule-sandbox",
                            location=f"task:{task.task_id}",
                            summary="Missing or invalid remediation payload in CLOSURE_REGRESSION task",
                        ),
                    ),
                    round_index=task.round_index,
                    project_id=self._project_id,
                )

            gate_id_override = task.gate_id or f"closure:{remediation.action_type}"
            replay = self._replay_with_hypothesis(
                chain,
                effective_hypothesis,
                gate_id_override=gate_id_override,
                remediation_override=remediation,
                headers=headers,
            )
            closure_verified = replay.waf_blocked or not replay.sink_triggered
            outcome = (
                ObservationOutcome.BLOCKED
                if closure_verified
                else ObservationOutcome.TRIGGERED
            )
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=gate_id_override,
                outcome=outcome,
                replay_result=replay,
                runtime_artifacts={
                    "http_status": replay.http_status,
                    "matched_rule_ids": list(replay.matched_rule_ids),
                    "waf_blocked": replay.waf_blocked,
                    "sink_triggered": replay.sink_triggered,
                    "entry_point": entry_point,
                    "vuln_type": vuln_type,
                    "payload_tested": redacted_payload,
                    "headers": redacted_headers,
                    "encoding": encoding,
                    "canonical_payload_match": canonical_match,
                    "remediation_action_type": remediation.action_type,
                    "remediation_title": remediation.title,
                    "closure_verified": closure_verified,
                    "sandbox_tier": self.SANDBOX_TIER.value,
                },
                evidences=replay.evidences,
                round_index=task.round_index,
                project_id=self._project_id,
            )

        if task.stage not in self.SUPPORTED_STAGES:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={
                    "stage": task.stage.value,
                    "gate_id": task.gate_id,
                    "reason": "unsupported_stage_for_local_rule_sandbox",
                    "headers": redacted_headers,
                    "encoding": encoding,
                    "entry_point": entry_point,
                    "vuln_type": vuln_type,
                    "sandbox_tier": self.SANDBOX_TIER.value,
                },
                evidences=(
                    Evidence(
                        source="rule:local-rule-sandbox",
                        location=f"task:{task.task_id}/{task.stage.value}",
                        summary=(
                            f"LocalRuleSandbox only verifies WAF/code-entry stages; stage "
                            f"'{task.stage.value}' for gate '{task.gate_id}' requires topology/network "
                            "or runtime container confirmation."
                        ),
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        gate_id_override = task.gate_id or "gate-p3-waf"
        replay = self._replay_with_hypothesis(
            chain,
            effective_hypothesis,
            gate_id_override=gate_id_override,
            headers=headers,
        )
        outcome = (
            ObservationOutcome.BLOCKED
            if (replay.waf_blocked or not replay.sink_triggered)
            else ObservationOutcome.TRIGGERED
        )
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=gate_id_override,
            outcome=outcome,
            replay_result=replay,
            runtime_artifacts={
                "http_status": replay.http_status,
                "matched_rule_ids": list(replay.matched_rule_ids),
                "waf_blocked": replay.waf_blocked,
                "sink_triggered": replay.sink_triggered,
                "entry_point": entry_point,
                "vuln_type": vuln_type,
                "payload_tested": redacted_payload,
                "headers": redacted_headers,
                "encoding": encoding,
                "canonical_payload_match": canonical_match,
                "sandbox_tier": self.SANDBOX_TIER.value,
            },
            evidences=replay.evidences,
            round_index=task.round_index,
            project_id=self._project_id,
        )

    def _replay_with_hypothesis(
        self,
        chain: AttackChain,
        hypothesis: ExploitHypothesis | None,
        gate_id_override: str | None = None,
        remediation_override: RemediationOption | None = None,
        headers: dict[str, str] | None = None,
    ) -> SandboxReplayResult:
        """Evaluate WAF rules, parser transforms, and overlays using an explicit hypothesis."""
        entry_point = hypothesis.entry_point if hypothesis else "/"
        vuln_type = hypothesis.vuln_type if hypothesis else "SQLi"
        payload = hypothesis.minimal_payload if hypothesis else ""
        target_gate_id = gate_id_override or "gate-p3-waf"
        if remediation_override is not None:
            overlays = [remediation_override]
        else:
            with self._lock:
                overlays = list(self._chain_overlays.get(chain.chain_id, []))
        _ = headers  # Reserved for downstream L7/WAF request replay inspection

        # 1. Check virtual WAF patch overlay applied in sandbox
        for rem in overlays:
            if rem.action_type == "waf_virtual_patch":
                normalized = self._redactor.redact_text(_decode_payload_variants(payload))
                return SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id=target_gate_id,
                    waf_blocked=True,
                    sink_triggered=False,
                    http_status=403,
                    matched_rule_ids=("VP-99001",),
                    sandbox_tier=self.SANDBOX_TIER,
                    evidences=(
                        Evidence(
                            source="rule:local-rule-sandbox",
                            location=f"coraza/virtual_patches/{chain.chain_id}.conf:VP-99001",
                            summary=(
                                f"Virtual patch VP-99001 blocked normalized payload on {entry_point} "
                                f"(decoded={normalized!r})"
                            ),
                        ),
                    ),
                )

        # 2. Check non-WAF remediation overlays (code patch / advisory non-HTTP fixes)
        for rem in overlays:
            if rem.action_type == "code_patch":
                return SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id=gate_id_override or "gate-closure-code_patch",
                    waf_blocked=False,
                    sink_triggered=False,
                    http_status=403,
                    matched_rule_ids=(),
                    sandbox_tier=self.SANDBOX_TIER,
                    evidences=(
                        Evidence(
                            source="rule:local-rule-sandbox",
                            location=f"sandbox-overlay:{rem.action_type}",
                            summary=f"Remediation '{rem.title}' prevented sink trigger/lateral impact for {entry_point}",
                        ),
                    ),
                )
            if rem.action_type in (
                "sg_tighten",
                "edr_policy_harden",
                "iam_least_privilege",
                "baseline_harden",
            ):
                # N2-1 / PRD §6.11 / ARCH §6.6: benign-control verification is
                # HTTP-probe only in every sandbox tier, so a non-HTTP control
                # (security group, IAM least privilege, baseline/EDR hardening)
                # cannot be proven closed here. Report the probe as not executed
                # so verify_closure() cannot claim closure on this remediation.
                return SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id=gate_id_override or f"gate-closure-{rem.action_type}",
                    waf_blocked=False,
                    sink_triggered=False,
                    http_status=None,
                    matched_rule_ids=(),
                    probe_executed=False,
                    sandbox_tier=self.SANDBOX_TIER,
                    evidences=(
                        Evidence(
                            source="rule:local-rule-sandbox",
                            location=f"sandbox-overlay:{rem.action_type}",
                            summary=(
                                f"Advisory remediation '{rem.title}' ({rem.action_type}) cannot be "
                                "verified by the HTTP-only benign-control contract; not closable"
                            ),
                        ),
                    ),
                )

        # 3. Evaluate persisted WAF_POLICY + WAF_RULE nodes along the chain path
        waf_policies: list[SecurityNode] = []
        for nid in chain.path_node_ids:
            node = self._store.get_node(nid, project_id=self._project_id)
            if node is not None and node.node_type == NodeType.WAF_POLICY:
                waf_policies.append(node)

        if not waf_policies:
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id=target_gate_id,
                waf_blocked=False,
                sink_triggered=True,
                http_status=200,
                matched_rule_ids=(),
                sandbox_tier=self.SANDBOX_TIER,
                evidences=(
                    Evidence(
                        source="rule:local-rule-sandbox",
                        location=f"target-app:{entry_point}",
                        summary=f"No WAF policy protects path; {vuln_type} sink triggered directly on {entry_point}",
                    ),
                ),
            )

        blocking_policies = [
            p
            for p in waf_policies
            if str(p.attributes.get("mode", "detection_only")).strip().lower() == "block"
        ]
        if not blocking_policies:
            first_policy = waf_policies[0]
            mode = str(first_policy.attributes.get("mode", "detection_only")).lower()
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id=target_gate_id,
                waf_blocked=False,
                sink_triggered=True,
                http_status=200,
                matched_rule_ids=(),
                sandbox_tier=self.SANDBOX_TIER,
                evidences=(
                    Evidence(
                        source="rule:local-rule-sandbox",
                        location=first_policy.node_id,
                        summary=f"WAF policy mode={mode} logged probe without blocking; sink triggered",
                    ),
                ),
            )

        has_unicode_escape = bool(_UNICODE_ESCAPE_RE.search(payload))
        has_double_url_escape = bool(_DOUBLE_URL_ESCAPE_RE.search(payload))
        has_url_escape = bool(_URL_ESCAPE_RE.search(payload))

        all_candidate_rule_ids: list[str] = []
        for policy in blocking_policies:
            rules = [
                self._store.get_node(edge.target_id, project_id=self._project_id)
                for edge in self._store.outgoing(policy.node_id, project_id=self._project_id)
                if (edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation))
                == RelationType.HAS_RULE.value
            ]
            matching_rules = [
                r
                for r in rules
                if r is not None
                and str(r.attributes.get("action", "deny")).lower() in ("deny", "block", "drop")
                and _rule_matches_vuln(r, vuln_type)
            ]
            for rule in matching_rules:
                raw_transforms = [str(t).lower() for t in rule.attributes.get("transforms", [])]
                transforms = set(raw_transforms)
                unicode_ok = (not has_unicode_escape) or bool(
                    transforms & {"jsdecode", "utf8tounicode", "urldecodeuni"}
                )
                urldecode_count = sum(1 for t in raw_transforms if t in {"urldecode", "urldecodeuni"})
                if has_double_url_escape:
                    url_ok = ("urldecodeuni" in transforms and urldecode_count >= 2) or (
                        urldecode_count >= 2
                    )
                elif has_url_escape:
                    url_ok = bool(transforms & {"urldecode", "urldecodeuni"})
                else:
                    url_ok = True
                if unicode_ok and url_ok:
                    rule_id = str(rule.attributes.get("rule_id", rule.node_id))
                    return SandboxReplayResult(
                        chain_id=chain.chain_id,
                        gate_id=target_gate_id,
                        waf_blocked=True,
                        sink_triggered=False,
                        http_status=403,
                        matched_rule_ids=(rule_id,),
                        sandbox_tier=self.SANDBOX_TIER,
                        evidences=(
                            Evidence(
                                source="rule:local-rule-sandbox",
                                location=f"coraza:{rule_id}",
                                summary=f"WAF rule {rule_id} deterministically blocked {vuln_type} probe on {entry_point}",
                            ),
                        ),
                    )
                all_candidate_rule_ids.append(str(rule.attributes.get("rule_id", rule.node_id)))

        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id=target_gate_id,
            waf_blocked=False,
            sink_triggered=True,
            http_status=200,
            matched_rule_ids=(),
            sandbox_tier=self.SANDBOX_TIER,
            evidences=(
                Evidence(
                    source="rule:local-rule-sandbox",
                    location=f"{blocking_policies[0].node_id}:parser-diff",
                    summary=(
                        f"Parser-differential bypass on {entry_point}: candidate rules {all_candidate_rule_ids} "
                        "lack Unicode/URL normalization for payload"
                    ),
                ),
            ),
        )

    def verify_benign_control(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> tuple[bool, Evidence]:
        """Synthesize and evaluate a benign control probe against ``remediation``."""
        entry_point = chain.exploit_hypothesis.entry_point if chain.exploit_hypothesis else "/"
        preview = (remediation.patch_preview or "").strip()
        control_passed = True
        detail = (
            f"benign control payload {_BENIGN_CONTROL_PAYLOAD!r} passed under "
            f"remediation '{remediation.action_type}'"
        )

        if remediation.action_type == "waf_virtual_patch" and preview:
            for m in _MODSEC_RX_RE.finditer(preview):
                pattern = (m.group(1) or m.group(2) or "").strip()
                if not pattern:
                    continue
                try:
                    if re.search(pattern, _BENIGN_CONTROL_PAYLOAD, re.IGNORECASE):
                        control_passed = False
                        detail = (
                            f"overly broad WAF virtual patch regex {pattern!r} "
                            f"blocked benign control payload {_BENIGN_CONTROL_PAYLOAD!r}"
                        )
                        break
                except re.error:
                    continue
            if control_passed:
                lower_preview = preview.lower()
                has_unconditional_deny = (
                    ("return 403" in lower_preview or "deny all" in lower_preview)
                    and "if (" not in lower_preview
                    and "if(" not in lower_preview
                    and "allow " not in lower_preview
                )
                if has_unconditional_deny:
                    control_passed = False
                    detail = (
                        f"unconditional deny/403 virtual patch on {entry_point} "
                        f"blocked benign control payload {_BENIGN_CONTROL_PAYLOAD!r}"
                    )
        elif remediation.action_type == "sg_tighten" and preview:
            lower_preview = preview.lower()
            if "deny all" in lower_preview and "allow " not in lower_preview:
                control_passed = False
                detail = (
                    f"unconditional 'deny all' without allowlist on {entry_point} "
                    f"blocked benign control payload {_BENIGN_CONTROL_PAYLOAD!r}"
                )

        evidence = Evidence(
            source="rule:local-rule-sandbox:control",
            location=f"control-probe:{entry_point}",
            summary=f"Synthetic benign control check on {entry_point}: {detail} (control_passed={control_passed})",
        )
        return control_passed, evidence

    def verify_closure(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        """Apply ``remediation`` in a stateless task-scoped overlay and replay attack + benign control."""
        replay = self._replay_with_hypothesis(
            chain,
            chain.exploit_hypothesis,
            remediation_override=remediation,
        )
        # N2-1: a remediation the HTTP-only contract cannot replay (advisory
        # non-HTTP controls) must never report closure.
        attack_broken = replay.probe_executed and (
            replay.waf_blocked or not replay.sink_triggered
        )
        control_passed, control_evidence = self.verify_benign_control(chain, remediation)
        closed = bool(attack_broken and control_passed and not remediation.advisory)
        return ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=closed,
            replay_result=replay,
            evidences=(*replay.evidences, control_evidence),
            control_passed=control_passed,
        )


__all__ = ["LocalRuleSandbox", "generate_sandbox_compose"]
