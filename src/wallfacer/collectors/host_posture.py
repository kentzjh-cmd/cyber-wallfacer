"""Offline host-posture analyzer for privesc, persistence, and EDR-silencing hypotheses.

This module is strictly read-only and offline. Every emitted finding is an
epistemic hypothesis graded ``configured`` / ``VerificationLevel.STATIC_ANALYSIS``;
it MUST NOT be used to prune or close attack chains without runtime/sandbox proof.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.collectors._io import safe_read_json
from wallfacer.models import Evidence, VerificationLevel

_DANGEROUS_CAPS = frozenset(
    {
        "cap_sys_admin",
        "cap_sys_ptrace",
        "cap_sys_module",
        "cap_bpf",
        "cap_perfmon",
        "cap_setuid",
        "cap_setgid",
        "cap_dac_override",
        "cap_dac_read_search",
    }
)


@dataclass(frozen=True, slots=True)
class PostureHypothesis:
    """One offline, evidence-backed hypothesis about post-compromise risk."""

    hypothesis_id: str
    category: str  # "privesc" | "persistence" | "edr_silencing" | "lateral"
    severity: str  # "critical" | "high" | "medium" | "low"
    summary: str
    epistemic_grade: str = "configured"
    verification_level: VerificationLevel = VerificationLevel.STATIC_ANALYSIS
    evidence: tuple[Evidence, ...] = ()
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize hypothesis into a JSON-safe dict preserving epistemic grade."""
        return {
            "hypothesis_id": self.hypothesis_id,
            "category": self.category,
            "severity": self.severity,
            "summary": self.summary,
            "epistemic_grade": self.epistemic_grade,
            "verification_level": self.verification_level.value,
            "remediation": self.remediation,
            "evidence": [
                {
                    "source": e.source,
                    "location": e.location,
                    "summary": e.summary,
                }
                for e in self.evidence
            ],
        }


@dataclass(frozen=True, slots=True)
class HostPostureAssessment:
    """Structured offline posture assessment for a single host or workload."""

    host_id: str
    os_info: str = ""
    kernel: str = ""
    service_name: str = ""
    edr_mode: str = "none"
    epistemic_grade: str = "configured"
    verification_level: VerificationLevel = VerificationLevel.STATIC_ANALYSIS
    hypotheses: tuple[PostureHypothesis, ...] = field(default_factory=tuple)

    @property
    def by_category(self) -> dict[str, list[PostureHypothesis]]:
        """Group hypotheses by risk category."""
        grouped: dict[str, list[PostureHypothesis]] = {
            "privesc": [],
            "persistence": [],
            "edr_silencing": [],
            "lateral": [],
        }
        for hyp in self.hypotheses:
            grouped.setdefault(hyp.category, []).append(hyp)
        return grouped

    def to_dict(self) -> dict[str, Any]:
        """Serialize full assessment into a JSON-safe dictionary."""
        return {
            "schema_version": "wallfacer.host_posture.v1",
            "host_id": self.host_id,
            "os_info": self.os_info,
            "kernel": self.kernel,
            "service_name": self.service_name,
            "edr_mode": self.edr_mode,
            "epistemic_grade": self.epistemic_grade,
            "verification_level": self.verification_level.value,
            "summary": {
                "total_hypotheses": len(self.hypotheses),
                "by_category": {k: len(v) for k, v in self.by_category.items()},
            },
            "hypotheses": [h.to_dict() for h in self.hypotheses],
        }


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [p.strip() for p in value.replace(",", " ").split() if p.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(p).strip() for p in value if str(p).strip()]
    return []


def assess_host_posture(
    posture: Mapping[str, Any],
    *,
    source_ref: str = "host-posture-snapshot",
) -> HostPostureAssessment:
    """Evaluate an offline host posture snapshot into explicit hypotheses."""
    host_id = str(posture.get("host_id") or posture.get("host") or "unknown-host")
    os_info = str(posture.get("os") or "")
    kernel = str(posture.get("kernel") or "")
    service_name = str(posture.get("service") or "")
    edr_mode = str(posture.get("edr_mode") or "none").strip().lower() or "none"
    sandbox = posture.get("systemd_sandbox") or {}
    if not isinstance(sandbox, Mapping):
        sandbox = {}
    runtime = posture.get("runtime_config") or {}
    if not isinstance(runtime, Mapping):
        runtime = {}
    fs_perms = posture.get("filesystem_permissions") or {}
    if not isinstance(fs_perms, Mapping):
        fs_perms = {}
    network = posture.get("network") or {}
    if not isinstance(network, Mapping):
        network = {}

    hyps: list[PostureHypothesis] = []

    def _ev(field_name: str, summary: str) -> tuple[Evidence, ...]:
        return (
            Evidence(
                source="host-posture-offline",
                location=f"{source_ref}:{field_name}",
                summary=summary,
            ),
        )

    # --- 1. Privilege Escalation & Sandbox Hypotheses ---
    if "no_new_privileges" in sandbox and not _as_bool(sandbox.get("no_new_privileges")):
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:no_new_privs_disabled",
                category="privesc",
                severity="high",
                summary=(
                    f"{service_name or 'Service'} runs with NoNewPrivileges=no; "
                    "SUID/kernel LPE exploits are not blocked by PR_SET_NO_NEW_PRIVS."
                ),
                evidence=_ev("systemd_sandbox.no_new_privileges", "NoNewPrivileges=no"),
                remediation="Set NoNewPrivileges=yes in the service systemd override.",
            )
        )

    protect_sys = str(sandbox.get("protect_system") or "").strip().lower()
    if protect_sys in ("no", "false", ""):
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:protect_system_disabled",
                category="privesc",
                severity="medium",
                summary=(
                    f"{service_name or 'Service'} runs with ProtectSystem={protect_sys or 'unset'}; "
                    "system paths are not mounted read-only inside the service namespace."
                ),
                evidence=_ev("systemd_sandbox.protect_system", f"ProtectSystem={protect_sys or 'unset'}"),
                remediation="Set ProtectSystem=strict and allowlist writable data paths via ReadWritePaths=.",
            )
        )

    caps = [c.lower() for c in _as_str_list(sandbox.get("capability_bounding_set"))]
    matched_caps = sorted(c for c in caps if c in _DANGEROUS_CAPS)
    if matched_caps:
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:broad_capabilities",
                category="privesc",
                severity="high",
                summary=(
                    f"CapabilityBoundingSet retains {len(matched_caps)} high-risk cap(s): "
                    f"{', '.join(matched_caps[:6])}."
                ),
                evidence=_ev(
                    "systemd_sandbox.capability_bounding_set",
                    f"Retained high-risk caps: {', '.join(matched_caps)}",
                ),
                remediation="Drop unnecessary capabilities via CapabilityBoundingSet= in systemd override.",
            )
        )

    if "disable_functions" in runtime and not _as_str_list(runtime.get("disable_functions")):
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:exec_functions_unrestricted",
                category="privesc",
                severity="high",
                summary=(
                    "Runtime disable_functions is empty; exec/system/proc_open remain available "
                    "for reverse shells or local exploit staging."
                ),
                evidence=_ev("runtime_config.disable_functions", "disable_functions is empty"),
                remediation="Restrict exec/shell_exec/system/passthru/proc_open/popen where unused.",
            )
        )

    if "open_basedir" in runtime and not str(runtime.get("open_basedir") or "").strip():
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:open_basedir_unrestricted",
                category="privesc",
                severity="medium",
                summary="open_basedir is unset; runtime code can access arbitrary readable filesystem paths.",
                evidence=_ev("runtime_config.open_basedir", "open_basedir is empty"),
                remediation="Constrain open_basedir to application and data directories.",
            )
        )

    if _as_bool(posture.get("sudo_granted")):
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:sudo_granted",
                category="privesc",
                severity="critical",
                summary="Service user has sudo privileges; potential direct local privilege escalation.",
                evidence=_ev("sudo_granted", "sudo_granted=true"),
                remediation="Remove unnecessary sudoers entries for the service account.",
            )
        )

    # --- 2. Persistence Hypotheses ---
    writable_configs = _as_str_list(fs_perms.get("writable_config_files"))
    if writable_configs:
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:writable_config_persistence",
                category="persistence",
                severity="high",
                summary=(
                    f"Service account can write config file(s) ({', '.join(writable_configs)}); "
                    "enables stealthy persistence loaded on every request."
                ),
                evidence=_ev(
                    "filesystem_permissions.writable_config_files",
                    f"Writable configs: {', '.join(writable_configs)}",
                ),
                remediation="Set config ownership to root:<service-group> with mode 0640.",
            )
        )

    if _as_bool(fs_perms.get("webroot_writable")):
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:writable_webroot",
                category="persistence",
                severity="high",
                summary="Webroot is writable by service account; enables persistent webshell drop.",
                evidence=_ev("filesystem_permissions.webroot_writable", "webroot_writable=true"),
                remediation="Keep application code directory read-only for the service user.",
            )
        )

    # --- 3. Lateral Movement Hypotheses ---
    db_local = _as_bool(network.get("local_db_reachable"))
    creds_readable = bool(_as_str_list(fs_perms.get("readable_config_files")))
    if db_local and creds_readable:
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:local_db_pivot",
                category="lateral",
                severity="high",
                summary=(
                    "Service user can read DB credentials and connect to local database listener; "
                    "in-process data exfiltration is possible without lateral network hops."
                ),
                evidence=_ev(
                    "network.local_db_reachable",
                    "local_db_reachable=true with readable config credentials",
                ),
                remediation="Enforce least-privilege DB user grants and isolate sensitive tables/credentials.",
            )
        )

    # --- 4. EDR-Silencing / Evasion Hypotheses ---
    if edr_mode in ("none", "absent", "disabled"):
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:edr_absent_silent",
                category="edr_silencing",
                severity="high",
                summary=(
                    "No EDR agent/policy is active on this host (edr_mode=none); "
                    "post-compromise activity requires no bypass to remain silent."
                ),
                evidence=_ev("edr_mode", f"edr_mode={edr_mode}"),
                remediation="Enroll host into EDR/Wazuh with active detection and enforcement policy.",
            )
        )
    elif edr_mode == "detect_only":
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:edr_detect_only",
                category="edr_silencing",
                severity="medium",
                summary="EDR runs in detect_only mode; exploitation alerts may fire without active blocking.",
                evidence=_ev("edr_mode", "edr_mode=detect_only"),
                remediation="Promote high-confidence rules to active block mode after staging validation.",
            )
        )

    if db_local and (writable_configs or creds_readable):
        hyps.append(
            PostureHypothesis(
                hypothesis_id=f"posture:{host_id}:in_process_lotl_silent",
                category="edr_silencing",
                severity="medium",
                summary=(
                    "Config persistence and local DB access can execute purely in-process "
                    "without spawning execve/sh child processes, potentially evading exec-only EDR rules."
                ),
                evidence=_ev(
                    "in_process_lotl",
                    "writable_config_files or readable_config_files paired with local_db_reachable",
                ),
                remediation="Enable file-integrity monitoring (FIM) on config files and DB query audit logging.",
            )
        )

    return HostPostureAssessment(
        host_id=host_id,
        os_info=os_info,
        kernel=kernel,
        service_name=service_name,
        edr_mode=edr_mode,
        hypotheses=tuple(hyps),
    )


def load_host_posture(path: str | Path) -> HostPostureAssessment:
    """Load and evaluate a host posture JSON snapshot from disk."""
    target = Path(path)
    data = safe_read_json(target)
    if not isinstance(data, dict):
        raise ValueError(f"Host posture snapshot must be a JSON object: {target}")
    return assess_host_posture(data, source_ref=str(target.name))


__all__ = [
    "HostPostureAssessment",
    "PostureHypothesis",
    "assess_host_posture",
    "load_host_posture",
]
