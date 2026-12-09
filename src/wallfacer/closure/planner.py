"""Minimal-cost remediation planner and proof-of-closure regression orchestrator."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wallfacer.models import (
    AttackChain,
    ControlLayer,
    GateVerdict,
    KillChainStage,
    NodeType,
    ProofOfClosureResult,
    RemediationOption,
    SecurityNode,
    VerificationContext,
    VulnType,
)
from wallfacer.sandbox import VerificationSandbox
from wallfacer.vulns import normalize_vuln_type

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

_VULN_MODSEC_OPERATOR: dict[str, str] = {
    VulnType.SQLI.value: "@detectSQLi",
    VulnType.XSS.value: "@detectXSS",
    VulnType.PATH_TRAVERSAL.value: "@rx (?:\\.\\./|\\.\\.\\\\|%2e%2e)",
    VulnType.OPEN_REDIRECT.value: "@rx ^https?://",
    VulnType.CMD_INJECTION.value: "@rx [;|&`$()]",
}

_COST_ORDER = {"low": 0, "medium": 1, "high": 2}
_TIME_ORDER = {"minutes": 0, "hours": 1, "days": 2}
_ACTION_TIEBREAK = {
    "waf_virtual_patch": 0,
    "sg_tighten": 1,
    "edr_policy_harden": 2,
    "dependency_upgrade": 3,
    "package_upgrade": 4,
    "code_patch": 5,
    "baseline_harden": 6,
    "iam_least_privilege": 7,
}


def _strip_param_prefix(hint: str) -> str:
    return hint.split(":", 1)[1].strip() if ":" in hint else hint.strip()


def _extract_chain_context(
    chain: AttackChain,
    store: GraphStore | None,
    context: VerificationContext | None,
) -> dict[str, Any]:
    """Gather provider, workload, parameter, and file/line metadata for tailored patches."""
    info: dict[str, Any] = {
        "waf_provider": "coraza",
        "edr_provider": "",
        "is_container": False,
        "is_self_hosted_host": False,
        "is_cloud_aws": False,
        "param_name": "",
        "framework": "",
        "file": "",
        "line": 0,
        "handler": "",
    }
    if context is not None:
        if context.entry.parameter_hints:
            info["param_name"] = _strip_param_prefix(context.entry.parameter_hints[0])
        if context.sink.file:
            info["file"] = context.sink.file
            info["line"] = context.sink.line

    if store is None:
        return info

    pid = chain.project_id
    sink_node = store.get_node(chain.target_node_id, project_id=pid)
    if sink_node is not None:
        info["file"] = str(sink_node.attributes.get("file") or info["file"])
        info["line"] = int(sink_node.attributes.get("line") or info["line"] or 0)

    for node_id in chain.path_node_ids:
        node = store.get_node(node_id, project_id=pid)
        if node is None:
            continue
        if node.node_type == NodeType.CODE_ENDPOINT:
            info["framework"] = str(node.attributes.get("framework") or info["framework"])
            info["handler"] = str(node.attributes.get("handler") or info["handler"])
            if not info["param_name"]:
                for attr_name in ("query_params", "body_params", "path_params", "header_params"):
                    raw_params = node.attributes.get(attr_name)
                    if isinstance(raw_params, (list, tuple)) and raw_params:
                        info["param_name"] = str(raw_params[0]).strip()
                        break
        elif node.node_type in (NodeType.WAF_POLICY, NodeType.WAF_RULE):
            prov = str(node.attributes.get("provider") or "").strip().lower()
            if prov:
                info["waf_provider"] = prov
        elif node.node_type == NodeType.CONTAINER:
            info["is_container"] = True
        elif node.node_type == NodeType.INGRESS_ROUTE:
            dep_kind = str(node.attributes.get("deployment_kind") or "").strip().lower()
            proxy_eng = str(node.attributes.get("proxy_engine") or "").strip().lower()
            if dep_kind == "self_hosted_proxy" or proxy_eng == "nginx" or "nginx" in node.name.lower():
                info["is_self_hosted_host"] = True

    if chain.exploit_hypothesis is not None and not info["param_name"]:
        vec = chain.exploit_hypothesis.vector or ""
        if "param=" in vec:
            info["param_name"] = vec.split("param=", 1)[1].split()[0].strip()

    for gate in chain.gates:
        if gate.stage == KillChainStage.WAF_BYPASS and gate.node_id:
            wnode = store.get_node(gate.node_id, project_id=pid)
            if wnode is not None and wnode.attributes.get("provider"):
                info["waf_provider"] = str(wnode.attributes["provider"]).strip().lower()
        elif gate.stage == KillChainStage.EDR_EVASION and gate.node_id:
            enode = store.get_node(gate.node_id, project_id=pid)
            if enode is not None and enode.attributes.get("provider"):
                info["edr_provider"] = str(enode.attributes["provider"]).strip().lower()

    for node_id in chain.blast_radius_node_ids:
        blast_node: SecurityNode | None = store.get_node(node_id, project_id=pid)
        if blast_node is None:
            continue
        if blast_node.node_type == NodeType.CONTAINER:
            info["is_container"] = True
        elif blast_node.node_type == NodeType.HOST:
            info["is_self_hosted_host"] = True
        elif blast_node.node_type in (NodeType.EDR_AGENT, NodeType.EDR_POLICY):
            prov = str(blast_node.attributes.get("provider") or "").strip().lower()
            if prov:
                info["edr_provider"] = prov
        elif blast_node.node_type in (NodeType.CLOUD_RESOURCE, NodeType.IAM_ROLE):
            prov = str(blast_node.attributes.get("provider") or "").strip().lower()
            kind = str(blast_node.attributes.get("resource_type") or "").strip().lower()
            if prov == "aws" or "aws" in kind or "iam" in kind:
                info["is_cloud_aws"] = True
    return info


def _build_waf_patch(
    *,
    entry_point: str,
    escaped_entry: str,
    vuln_type: str,
    waf_provider: str,
    param_name: str,
) -> str:
    modsec_op = _VULN_MODSEC_OPERATOR.get(vuln_type, "@rx .*")
    target_var = f"ARGS:{param_name}" if param_name else "ARGS"
    if waf_provider == "safeline":
        param_desc = f'"{param_name}"' if param_name else '"*"'
        return (
            "{\n"
            f'  "action": "deny",\n'
            f'  "path": "{escaped_entry}",\n'
            f'  "param": {param_desc},\n'
            f'  "vuln_type": "{vuln_type}"\n'
            "}"
        )
    if waf_provider == "nginx":
        return (
            f"location = {entry_point} {{\n"
            "  # Deny unvalidated inputs matching exploit pattern before upstream proxy\n"
            "  return 403;\n"
            "}"
        )
    return (
        f'SecRule REQUEST_URI "@beginsWith {escaped_entry}" '
        '"id:99001,phase:2,deny,status:403,t:urlDecodeUni,t:jsDecode,chain"\n'
        f'SecRule {target_var} "{modsec_op}" "t:none"'
    )


def _build_code_patch(
    *,
    chain: AttackChain,
    entry_point: str,
    vuln_type: str,
    ctx_info: dict[str, Any],
) -> str:
    file_loc = ctx_info["file"] or str(chain.target_node_id)
    line = int(ctx_info["line"] or 0)
    loc_label = f"{file_loc}:{line}" if line else file_loc
    param = ctx_info["param_name"] or "input"
    framework = ctx_info["framework"]
    comment_prefix = "//" if framework in ("express", "typescript", "javascript") else "#"

    if vuln_type == VulnType.SQLI.value and framework in ("express", "typescript", "javascript"):
        return (
            f"{comment_prefix} {loc_label} (handler={ctx_info['handler'] or 'route'})\n"
            f"{comment_prefix} Replace template interpolation with parameterized binding on '{param}':\n"
            "models.sequelize.query(\n"
            "  'WHERE col = :val',\n"
            f"  {{ replacements: {{ val: String({param}) }} }}\n"
            ")"
        )
    if vuln_type == VulnType.OPEN_REDIRECT.value:
        return (
            f"{comment_prefix} {loc_label}\n"
            "const ALLOWLIST = new Set(['example.com']);\n"
            f"const parsed = new URL(String({param}));\n"
            "if (!ALLOWLIST.has(parsed.hostname)) return res.status(403).end();"
        )
    if vuln_type == VulnType.PATH_TRAVERSAL.value:
        return (
            f"{comment_prefix} {loc_label}\n"
            f"const safeName = path.basename(String({param}));\n"
            "const targetPath = path.resolve(BASE_DIR, safeName);\n"
            "if (!targetPath.startsWith(BASE_DIR + path.sep)) return res.status(403).end();"
        )
    if vuln_type == VulnType.XSS.value:
        return (
            f"{comment_prefix} {loc_label}\n"
            "// Escape HTML/script context before template interpolation and enforce CSP"
        )
    if vuln_type == VulnType.IDOR.value:
        return (
            f"{comment_prefix} {loc_label} (entry={entry_point})\n"
            f"{comment_prefix} Enforce object ownership / role authorization before returning or mutating '{param}':\n"
            "if resource.owner_id != current_user.id and not current_user.is_admin:\n"
            "    return Forbidden(403)"
        )
    if vuln_type == VulnType.AUTH_BYPASS.value:
        return (
            f"{comment_prefix} {loc_label} (entry={entry_point})\n"
            f"{comment_prefix} Enforce authentication middleware on this route and reject anonymous requests:\n"
            "if current_user is None:\n"
            "    return Unauthorized(401)"
        )
    return (
        "@require_auth\n"
        f"# Replace unsafe sink usage at {loc_label} (entry={entry_point}) with validated binding"
    )


class MinimalCostClosurePlanner:
    """Rank cross-layer fixes by cost/speed and verify breakage inside a sandbox."""

    def plan_remediations(
        self,
        chain: AttackChain,
        *,
        store: GraphStore | None = None,
        context: VerificationContext | None = None,
    ) -> list[RemediationOption]:
        """Propose and rank minimal-cost remediations for open gates in ``chain``."""
        raw_entry = chain.exploit_hypothesis.entry_point if chain.exploit_hypothesis else "/"
        entry_point = raw_entry.replace("\r", " ").replace("\n", " ")
        escaped_entry = entry_point.replace("\\", "\\\\").replace('"', '\\"')
        vuln_type = normalize_vuln_type(
            chain.exploit_hypothesis.vuln_type if chain.exploit_hypothesis else ""
        )
        ctx_info = _extract_chain_context(chain, store, context)
        by_key: dict[tuple[str, KillChainStage | None], RemediationOption] = {}
        is_access_control_vuln = vuln_type in (VulnType.IDOR.value, VulnType.AUTH_BYPASS.value)

        # Component / system CVE upgrade remediation when anchored at a VULNERABILITY node
        cve_node = (
            store.get_node(chain.target_node_id, project_id=chain.project_id)
            if store is not None
            else None
        )
        if cve_node is not None and cve_node.node_type == NodeType.VULNERABILITY and cve_node.attributes.get("cve_id"):
            cve_id = str(cve_node.attributes.get("cve_id") or cve_node.name)
            pkg = str(cve_node.attributes.get("pkg") or "affected-package")
            installed = str(cve_node.attributes.get("installed_version") or "current")
            fixed = str(cve_node.attributes.get("fixed_version") or "").strip()
            pkg_class = str(cve_node.attributes.get("pkg_class") or "").strip().lower()
            pkg_type = str(cve_node.attributes.get("pkg_type") or "").strip().lower()
            is_dep = pkg_class in ("lang-pkgs", "language", "dependency", "library") or pkg_type in (
                "pip",
                "python-pkg",
                "poetry",
                "pipenv",
                "gomod",
                "npm",
                "yarn",
                "pnpm",
                "jar",
                "pom",
                "gradle",
            )
            target_ver = f">= {fixed}" if fixed else "latest patched release"
            action_type = "dependency_upgrade" if is_dep else "package_upgrade"
            layer = ControlLayer.CODE if is_dep else ControlLayer.HOST
            if pkg_type in ("pip", "python-pkg", "poetry", "pipenv"):
                cmd = f"pip install --upgrade '{pkg}{'>=' + fixed if fixed else ''}'"
            elif pkg_type == "gomod":
                cmd = f"go get {pkg}@v{fixed.lstrip('v')}" if fixed else f"go get -u {pkg}"
            elif pkg_type in ("npm", "yarn", "pnpm"):
                cmd = f"npm install {pkg}@{fixed}" if fixed else f"npm update {pkg}"
            else:
                cmd = (
                    f"# Rebuild base image / upgrade OS package '{pkg}' ({installed} -> {target_ver})\n"
                    f"apt-get update && apt-get install --only-upgrade -y {pkg}"
                )
            opt = RemediationOption(
                layer=layer,
                title=f"Upgrade {pkg} ({installed} -> {target_ver}) to remediate {cve_id}",
                action_type=action_type,
                estimated_cost="low",
                patch_preview=cmd,
                target_stage=KillChainStage.INITIAL_ACCESS if is_dep else KillChainStage.PRIVILEGE_ESCALATION,
                time_to_apply="minutes",
            )
            by_key.setdefault((opt.action_type, opt.target_stage), opt)

        for gate in chain.ordered_gates():
            if gate.verdict not in (GateVerdict.BYPASSED, GateVerdict.PARTIAL, GateVerdict.UNKNOWN):
                continue

            if gate.stage == KillChainStage.WAF_BYPASS:
                if is_access_control_vuln:
                    # WAF regex signatures cannot distinguish authenticated owner A vs non-owner B.
                    # Emit a code-level authorization patch instead of an ineffective virtual patch.
                    code_patch = _build_code_patch(
                        chain=chain,
                        entry_point=entry_point,
                        vuln_type=vuln_type,
                        ctx_info=ctx_info,
                    )
                    target_label = (
                        f"{ctx_info['file']}:{ctx_info['line']}"
                        if ctx_info["file"] and ctx_info["line"]
                        else entry_point
                    )
                    opt = RemediationOption(
                        layer=ControlLayer.CODE,
                        title=(
                            f"Enforce object ownership / authorization check for {vuln_type} "
                            f"at {target_label}"
                        ),
                        action_type="code_patch",
                        estimated_cost="low",
                        patch_preview=code_patch,
                        target_stage=KillChainStage.INITIAL_ACCESS,
                        time_to_apply="hours",
                    )
                    by_key.setdefault((opt.action_type, opt.target_stage), opt)
                    continue
                if gate.node_id is not None:
                    patch = _build_waf_patch(
                        entry_point=entry_point,
                        escaped_entry=escaped_entry,
                        vuln_type=vuln_type,
                        waf_provider=ctx_info["waf_provider"],
                        param_name=ctx_info["param_name"],
                    )
                    opt = RemediationOption(
                        layer=ControlLayer.WAF,
                        title=f"Deploy {ctx_info['waf_provider']} virtual patch on {entry_point}",
                        action_type="waf_virtual_patch",
                        estimated_cost="low",
                        patch_preview=patch,
                        target_stage=KillChainStage.WAF_BYPASS,
                        time_to_apply="minutes",
                    )
                else:
                    if ctx_info["is_container"] and not ctx_info["is_cloud_aws"]:
                        sg_patch = (
                            "# Enforce internal-only proxy ingress to container port\n"
                            "networks:\n  backend:\n    internal: true"
                        )
                        sg_title = f"Restrict {entry_point} container ingress exclusively to WAF proxy"
                    elif ctx_info["is_self_hosted_host"] and not ctx_info["is_cloud_aws"]:
                        sg_patch = (
                            "# Bind backend to loopback and allow only WAF/trusted IPs in Nginx + host firewall\n"
                            "allow 10.0.0.0/24;\n"
                            "deny all;\n"
                            "# Ensure upstream app listens on 127.0.0.1 only"
                        )
                        sg_title = f"Restrict {entry_point} host ingress via Nginx allowlist and loopback upstream"
                    else:
                        sg_patch = (
                            'resource "aws_security_group_rule" "enforce_waf_only" {\n'
                            '  type = "ingress"\n'
                            '  source_security_group_id = aws_security_group.waf_alb.id\n'
                            "}"
                        )
                        sg_title = f"Block WAF-bypass ingress and restrict {entry_point} to WAF/ALB SG"
                    opt = RemediationOption(
                        layer=ControlLayer.CLOUD,
                        title=sg_title,
                        action_type="sg_tighten",
                        estimated_cost="low",
                        patch_preview=sg_patch,
                        target_stage=KillChainStage.WAF_BYPASS,
                        time_to_apply="minutes",
                    )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage in (KillChainStage.PERIMETER_EXPOSURE, KillChainStage.PERSISTENCE):
                if ctx_info["is_container"] and not ctx_info["is_cloud_aws"]:
                    perim_patch = (
                        "# Bind host ports to loopback or private docker bridge only\n"
                        'ports:\n  - "127.0.0.1:8080:8080"'
                    )
                    perim_title = "Restrict container listener bindings to 127.0.0.1 / internal bridge"
                elif ctx_info["is_self_hosted_host"] and not ctx_info["is_cloud_aws"]:
                    perim_patch = (
                        "# Restrict Nginx / host firewall ingress to trusted CIDRs and bind app to 127.0.0.1\n"
                        "allow 10.0.0.0/24;\n"
                        "deny all;\n"
                        "# ufw default deny incoming && ufw allow from <trusted_cidr> to any port <waf_port>"
                    )
                    perim_title = "Restrict self-hosted Nginx / host firewall ingress and bind backend to loopback"
                else:
                    perim_patch = (
                        'resource "aws_security_group_rule" "restrict_cidr" {\n'
                        '  cidr_blocks = ["10.0.0.0/24"]\n'
                        "}"
                    )
                    perim_title = "Tighten security group ingress/egress boundaries"
                opt = RemediationOption(
                    layer=ControlLayer.CLOUD,
                    title=perim_title,
                    action_type="sg_tighten",
                    estimated_cost="low",
                    patch_preview=perim_patch,
                    target_stage=gate.stage,
                    time_to_apply="minutes",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.EDR_EVASION:
                if ctx_info["edr_provider"] == "wazuh":
                    edr_patch = (
                        "<ossec_config>\n"
                        "  <active-response>\n"
                        "    <disabled>no</disabled>\n"
                        "    <command>firewall-drop</command>\n"
                        "    <location>local</location>\n"
                        "    <level>6</level>\n"
                        "  </active-response>\n"
                        "</ossec_config>"
                    )
                    edr_title = "Enable Wazuh active-response (block) on target agent group"
                else:
                    edr_patch = '{"policy_mode": "block", "prevent_shell_spawn": true}'
                    edr_title = "Switch EDR runtime policy from detect_only to block"
                opt = RemediationOption(
                    layer=ControlLayer.EDR,
                    title=edr_title,
                    action_type="edr_policy_harden",
                    estimated_cost="medium",
                    patch_preview=edr_patch,
                    target_stage=KillChainStage.EDR_EVASION,
                    time_to_apply="minutes",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.INITIAL_ACCESS:
                code_patch = _build_code_patch(
                    chain=chain,
                    entry_point=entry_point,
                    vuln_type=vuln_type,
                    ctx_info=ctx_info,
                )
                target_label = (
                    f"{ctx_info['file']}:{ctx_info['line']}"
                    if ctx_info["file"] and ctx_info["line"]
                    else entry_point
                )
                opt = RemediationOption(
                    layer=ControlLayer.CODE,
                    title=(
                        f"Enforce object ownership / authorization check for {vuln_type} at {target_label}"
                        if is_access_control_vuln
                        else f"Patch {vuln_type} sink and validate input at {target_label}"
                    ),
                    action_type="code_patch",
                    estimated_cost="low" if is_access_control_vuln else "medium",
                    patch_preview=code_patch,
                    target_stage=KillChainStage.INITIAL_ACCESS,
                    time_to_apply="hours",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.PRIVILEGE_ESCALATION:
                opt = RemediationOption(
                    layer=ControlLayer.HOST,
                    title="Remediate container privilege escalation and enforce least-privilege runtime",
                    action_type="baseline_harden",
                    estimated_cost="medium",
                    patch_preview="securityContext:\n  privileged: false\n  readOnlyRootFilesystem: true",
                    target_stage=KillChainStage.PRIVILEGE_ESCALATION,
                    time_to_apply="hours",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage in (KillChainStage.LATERAL_MOVEMENT, KillChainStage.OBJECTIVE_IMPACT):
                if ctx_info["is_container"] and not ctx_info["is_cloud_aws"]:
                    lat_patch = (
                        "# Isolate workload database credentials and block inter-container lateral traffic\n"
                        "cap_drop:\n  - ALL"
                    )
                    lat_title = "Isolate container network segment and drop unused Linux capabilities"
                else:
                    lat_patch = '{"Effect": "Deny", "Action": "rds-data:*", "Resource": "*"}'
                    lat_title = "Constrain workload IAM role to least-privilege read scope"
                opt = RemediationOption(
                    layer=ControlLayer.IDENTITY,
                    title=lat_title,
                    action_type="iam_least_privilege",
                    estimated_cost="high",
                    patch_preview=lat_patch,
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
