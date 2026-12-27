"""Non-destructive dynamic runtime verifier for system/component CVEs and APT P1-P3 gates.

This module upgrades static CVE reachability chains (``VerificationLevel.STATIC_ANALYSIS``)
to dynamic runtime verification (``VerificationLevel.SANDBOX_CONFIRMED``) inside an explicitly
declared, isolated sandbox or staging container.

All probes are strictly defensive and non-destructive (no weaponized exploits, no reverse
shells, no persistent modifications):

- **P1 (``gate-p1-edr``)**: Executes an inert canary command (``id`` + nonce echo) inside
  the isolated container and queries the workspace's ``EdrObserver`` over the execution
  window to verify whether runtime EDR actually *blocks* or *detects* unauthorized shell
  execution.
- **P2 (``gate-p2-persistence``)**: Inspects ``/proc/self/status`` (``Uid``, ``CapEff``,
  ``NoNewPrivs``) and performs a self-cleaning root-filesystem writability check to verify
  whether persistence and privilege-escalation barriers are enforced at runtime.
- **P3 (``gate-cve-precondition``)**: Queries the live package/runtime manager inside the
  container (``importlib.metadata``, ``node``, ``dpkg-query``, ``apk``, ``rpm``) to verify
  whether the vulnerable package is actually present at runtime and whether its installed
  version is still vulnerable or already patched (``>= fixed_version``).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from wallfacer.agentcore import Redactor, RegexRedactor, enforce_verdict_evidence
from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    KillChainStage,
    ProofOfClosureResult,
    Reachability,
    RemediationOption,
    VerificationLevel,
)
from wallfacer.sandbox.edr_observer import observe_edr_window
from wallfacer.sandbox.edr_plane import EdrObserver

_CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_PKG_NAME_RE = re.compile(r"^[a-zA-Z0-9._:/@-]{1,128}$")
_NPM_PKG_NAME_RE = re.compile(r"^(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+$")
_SEMVER_PRERELEASE_RE = re.compile(
    r"^(?:[-._]?(?:a|alpha|b|beta|rc|pre|dev|preview|snapshot))(?:[^a-z]|$)",
    re.IGNORECASE,
)
_OS_PACKAGE_MANAGERS = frozenset(
    {"debian", "ubuntu", "apt", "alpine", "apk", "redhat", "centos", "rpm", "rocky", "alma"}
)
_MAX_OUTPUT_CHARS = 4096

# Dangerous Linux capability bits in CapEff (e.g. CAP_SYS_ADMIN=21, CAP_SYS_PTRACE=19, CAP_NET_ADMIN=12)
_HIGH_RISK_CAP_MASK = (1 << 21) | (1 << 19) | (1 << 12) | (1 << 16)

# Markers of a *host / container-runtime* failure of the verifier itself.
#
# A denied Docker socket, a stopped daemon, or an unknown container never reach
# the target workload, so they are not enforcement decisions of the target's EDR
# and must never be reported as a runtime BLOCK.
_DOCKER_RUNTIME_FAILURE_MARKERS: tuple[str, ...] = (
    "docker daemon socket",
    "cannot connect to the docker daemon",
    "is the docker daemon running",
    "docker: permission denied",
    "got permission denied",
    "error response from daemon",
    "docker.sock",
)


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Captured result of one confined runtime probe command."""

    command: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float = 0.0
    timed_out: bool = False


class RuntimeCommandRunner(Protocol):
    """Protocol for executing confined, non-destructive commands in a sandbox container."""

    @property
    def target_label(self) -> str:
        """Human-readable identifier of the isolated sandbox runtime."""
        ...

    def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        """Execute ``argv`` without a host shell inside the isolated sandbox runtime."""
        ...


class DockerExecRunner:
    """Confined ``docker exec`` runner targeting one explicitly declared sandbox container."""

    def __init__(self, container_name: str, *, docker_bin: str | None = None) -> None:
        cleaned = container_name.strip()
        if not _CONTAINER_NAME_RE.match(cleaned):
            raise ValueError(
                f"Invalid sandbox container name {container_name!r}: "
                "must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$"
            )
        self._container_name = cleaned
        self._docker_bin = docker_bin or shutil.which("docker") or "docker"

    @property
    def target_label(self) -> str:
        return f"docker:{self._container_name}"

    def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        if not argv:
            raise ValueError("argv must be non-empty")
        cmd = [self._docker_bin, "exec", self._container_name, *(str(a) for a in argv)]
        t0 = time.monotonic()
        try:
            proc = subprocess.run(  # noqa: S603 - fixed docker exec argv, shell=False, validated container
                cmd,
                capture_output=True,
                text=True,
                timeout=max(1.0, min(60.0, float(timeout))),
                check=False,
            )
            elapsed = (time.monotonic() - t0) * 1000.0
            return CommandResult(
                command=tuple(str(a) for a in argv),
                exit_code=int(proc.returncode),
                stdout=(proc.stdout or "")[:_MAX_OUTPUT_CHARS],
                stderr=(proc.stderr or "")[:_MAX_OUTPUT_CHARS],
                duration_ms=round(elapsed, 2),
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed = (time.monotonic() - t0) * 1000.0
            out = exc.stdout.decode("utf-8", errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = exc.stderr.decode("utf-8", errors="ignore") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return CommandResult(
                command=tuple(str(a) for a in argv),
                exit_code=124,
                stdout=out[:_MAX_OUTPUT_CHARS],
                stderr=f"timeout: {err}"[:_MAX_OUTPUT_CHARS],
                duration_ms=round(elapsed, 2),
                timed_out=True,
            )
        except OSError as exc:
            elapsed = (time.monotonic() - t0) * 1000.0
            return CommandResult(
                command=tuple(str(a) for a in argv),
                exit_code=127,
                stdout="",
                stderr=str(exc)[:_MAX_OUTPUT_CHARS],
                duration_ms=round(elapsed, 2),
                timed_out=False,
            )


def _is_container_runtime_unreachable(res: CommandResult) -> bool:
    """Return True when the probe failed because the container runtime was unreachable.

    A host-level Docker failure (socket permission denied, daemon not running,
    unknown container) never reaches the target workload. It is a failure of the
    *verifier infrastructure*, not an enforcement decision of the target's EDR,
    so the caller must map it to an inconclusive verdict instead of a block.
    """
    stderr = (res.stderr or "").lower()
    if not stderr:
        return False
    return any(marker in stderr for marker in _DOCKER_RUNTIME_FAILURE_MARKERS)


def _split_version_parts(
    raw: str,
) -> tuple[int, tuple[int, ...], str] | None:
    """Parse ``[epoch:]upstream[-revision]`` into ``(epoch, upstream_nums, suffix)``."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    epoch = 0
    if ":" in cleaned:
        epoch_str, rest = cleaned.split(":", 1)
        if epoch_str.isdigit():
            epoch = int(epoch_str)
            cleaned = rest
    cleaned = cleaned.lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", cleaned)
    if m is None:
        nums = [int(tok) for tok in re.findall(r"\d+", cleaned)]
        return (epoch, tuple(nums), "") if nums else None
    upstream = tuple(int(tok) for tok in m.group(1).split("."))
    suffix = m.group(2)
    return epoch, upstream, suffix


def _compare_version_suffix(left: str, right: str) -> int:
    """Compare Debian/RPM/semver suffixes where ``~`` and prereleases sort before release.

    Returns ``-1`` if ``left < right``, ``0`` if equal, ``1`` if ``left > right``.
    """
    if left == right:
        return 0
    # Split on '~' first: in Debian/RPM/Alpine versioning, '~' always sorts before
    # end-of-string (e.g. 1.0~rc1 < 1.0, 1-1~deb12u1 < 1-1~deb12u2 < 1-1).
    l_parts = left.split("~")
    r_parts = right.split("~")
    for idx in range(max(len(l_parts), len(r_parts))):
        l_has = idx < len(l_parts)
        r_has = idx < len(r_parts)
        if not l_has:
            # Left ended cleanly (no '~'), right has '~...' -> left > right.
            return 1
        if not r_has:
            # Left has '~...', right ended cleanly -> left < right.
            return -1
        lp, rp = l_parts[idx], r_parts[idx]
        if lp == rp:
            continue
        # SemVer / PEP 440 prerelease tags sort before an empty final release suffix.
        if idx == 0:
            if not lp and _SEMVER_PRERELEASE_RE.match(rp):
                return 1
            if not rp and _SEMVER_PRERELEASE_RE.match(lp):
                return -1
        # Compare segment-by-segment using numeric vs lexical tokens.
        l_tokens = re.findall(r"\d+|[^\d]+", lp)
        r_tokens = re.findall(r"\d+|[^\d]+", rp)
        for ti in range(max(len(l_tokens), len(r_tokens))):
            if ti >= len(l_tokens):
                return -1
            if ti >= len(r_tokens):
                return 1
            lt, rt = l_tokens[ti], r_tokens[ti]
            if lt == rt:
                continue
            if lt.isdigit() and rt.isdigit():
                li, ri = int(lt), int(rt)
                if li != ri:
                    return -1 if li < ri else 1
            else:
                return -1 if lt < rt else 1
    return 0


def _compare_parsed_versions(
    left: tuple[int, tuple[int, ...], str],
    right: tuple[int, tuple[int, ...], str],
) -> int:
    l_epoch, lv, l_suffix = left
    r_epoch, rv, r_suffix = right
    if l_epoch != r_epoch:
        return -1 if l_epoch < r_epoch else 1
    max_len = max(len(lv), len(rv))
    lv_padded = lv + (0,) * (max_len - len(lv))
    rv_padded = rv + (0,) * (max_len - len(rv))
    if lv_padded != rv_padded:
        return -1 if lv_padded < rv_padded else 1
    return _compare_version_suffix(l_suffix, r_suffix)


def _version_tuple(raw: str) -> tuple[int, ...]:
    """Extract a comparable numeric version tuple from semver / PEP440 / distro version strings."""
    parsed = _split_version_parts(raw)
    if parsed is None:
        return ()
    return parsed[1]


def is_version_fixed(live_version: str, fixed_version: str) -> bool | None:
    """Return True if ``live_version >= fixed_version``, False if older, None if incomparable.

    Supports comma/semicolon-separated multi-branch Trivy ``FixedVersion`` lists
    (e.g. ``"3.2.25, 4.2.11, 5.0.3"``) without falsely treating a lower branch's
    fix as patching a newer vulnerable branch.
    """
    lv_parsed = _split_version_parts(live_version)
    if lv_parsed is None or not lv_parsed[1]:
        return None
    raw_branches = [b.strip() for b in re.split(r"[,;]", fixed_version) if b.strip()]
    if not raw_branches:
        return None
    parsed_branches: list[tuple[int, tuple[int, ...], str]] = []
    for branch in raw_branches:
        bp = _split_version_parts(branch)
        if bp is None or not bp[1]:
            return None
        parsed_branches.append(bp)
    if len(parsed_branches) == 1:
        return _compare_parsed_versions(lv_parsed, parsed_branches[0]) >= 0

    max_branch = parsed_branches[0]
    for bp in parsed_branches[1:]:
        if _compare_parsed_versions(bp, max_branch) > 0:
            max_branch = bp
    if _compare_parsed_versions(lv_parsed, max_branch) >= 0:
        return True

    l_epoch, lv, _ = lv_parsed
    l_major = lv[0]
    l_minor = lv[1] if len(lv) > 1 else 0
    same_minor = [
        bp
        for bp in parsed_branches
        if bp[0] == l_epoch and bp[1][0] == l_major and (bp[1][1] if len(bp[1]) > 1 else 0) == l_minor
    ]
    if same_minor:
        return all(_compare_parsed_versions(lv_parsed, bp) >= 0 for bp in same_minor)
    same_major = [bp for bp in parsed_branches if bp[0] == l_epoch and bp[1][0] == l_major]
    if same_major:
        return all(_compare_parsed_versions(lv_parsed, bp) >= 0 for bp in same_major)
    return False


def _parse_proc_status(stdout: str) -> dict[str, Any]:
    """Parse uid, CapEff, NoNewPrivs, and ROOTFS_WRITABLE from P2 probe stdout."""
    info: dict[str, Any] = {
        "uid": None,
        "cap_eff_hex": "",
        "high_risk_caps": False,
        "no_new_privs": False,
        "rootfs_writable": None,
    }
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if info["uid"] is None and line.isdigit():
            info["uid"] = int(line)
        elif line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                info["uid"] = int(parts[1])
        elif line.startswith("CapEff:"):
            parts = line.split()
            if len(parts) >= 2:
                hex_val = parts[1].strip()
                info["cap_eff_hex"] = hex_val
                try:
                    cap_int = int(hex_val, 16)
                    info["high_risk_caps"] = bool(cap_int & _HIGH_RISK_CAP_MASK)
                except ValueError:
                    pass
        elif line.startswith("NoNewPrivs:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].strip() == "1":
                info["no_new_privs"] = True
        elif line.startswith("ROOTFS_WRITABLE="):
            val = line.split("=", 1)[1].strip().lower()
            if val in ("true", "1"):
                info["rootfs_writable"] = True
            elif val in ("false", "0"):
                info["rootfs_writable"] = False
            else:
                info["rootfs_writable"] = None
    return info


@dataclass(frozen=True, slots=True)
class CveDynamicVerificationResult:
    """Structured outcome of dynamic P1-P3 runtime verification for a CVE AttackChain."""

    chain_id: str
    target_runtime: str
    cve_id: str
    package_name: str
    live_installed_version: str
    fixed_version: str
    p1_edr_verdict: GateVerdict
    p2_persistence_verdict: GateVerdict
    p3_cve_verdict: GateVerdict
    chain_status: ChainStatus
    verification_level: VerificationLevel
    edr_alerts_observed: int = 0
    summary: str = ""
    evidences: tuple[Evidence, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        """Serialize result for agent tool / MCP JSON output."""
        return {
            "chain_id": self.chain_id,
            "target_runtime": self.target_runtime,
            "cve_id": self.cve_id,
            "package_name": self.package_name,
            "live_installed_version": self.live_installed_version,
            "fixed_version": self.fixed_version,
            "p1_edr_verdict": self.p1_edr_verdict.value,
            "p2_persistence_verdict": self.p2_persistence_verdict.value,
            "p3_cve_verdict": self.p3_cve_verdict.value,
            "chain_status": self.chain_status.value,
            "verification_level": self.verification_level.value,
            "edr_alerts_observed": self.edr_alerts_observed,
            "summary": self.summary,
            "evidences": [
                {"source": e.source, "location": e.location, "summary": e.summary}
                for e in self.evidences
            ],
        }


class CveRuntimeVerifier:
    """Dynamic P1-P3 runtime verifier for CVE AttackChains inside an isolated sandbox."""

    def __init__(
        self,
        runner: RuntimeCommandRunner,
        *,
        edr_observer: EdrObserver | None = None,
        redactor: Redactor | None = None,
        command_timeout: float = 10.0,
    ) -> None:
        self._runner = runner
        self._edr_observer = edr_observer
        self._redactor = redactor or RegexRedactor()
        self._timeout = command_timeout

    def _redact(self, text: str) -> str:
        return self._redactor.redact_text(text)

    def _verify_p1_edr(
        self,
        store: GraphStore,
        chain: AttackChain,
        existing_gate: ControlGate | None,
    ) -> tuple[ControlGate, int]:
        """P1: Run an inert shell-canary command and query EDR alert window."""
        nonce = uuid.uuid4().hex[:10]
        window_start = datetime.now(timezone.utc)
        res = self._runner.run(
            ["sh", "-c", 'printf "wallfacer-edr-canary-%s\\n" "$1"; id', "_", nonce],
            timeout=self._timeout,
        )
        window_end = datetime.now(timezone.utc)

        # A Docker/host failure never reaches the workload: classify it up front
        # so it can never be mistaken for a runtime block enforced by the target.
        runtime_unreachable = _is_container_runtime_unreachable(res)

        evidences: list[Evidence] = []
        redacted_out = self._redact((res.stdout or res.stderr).strip())[:240]
        evidences.append(
            Evidence(
                source="cve-runtime-p1-canary",
                location=self._runner.target_label,
                summary=(
                    f"Inert shell canary exit={res.exit_code} ({res.duration_ms}ms): "
                    f"{redacted_out or 'no output'}"
                ),
            )
        )
        if runtime_unreachable:
            daemon_error = self._redact((res.stderr or "").strip())[:500]
            evidences.append(
                Evidence(
                    source="cve-runtime-p1-runtime-unreachable",
                    location=self._runner.target_label,
                    summary=(
                        "Container runtime unreachable while executing the inert canary "
                        f"(exit={res.exit_code}): "
                        f"{daemon_error or 'no container runtime error captured'}"
                    ),
                )
            )

        edr_alerts = 0
        edr_blocked_action = False
        if self._edr_observer is not None:
            edr_ev, obs = observe_edr_window(
                self._edr_observer,
                store,
                chain,
                window_start,
                window_end,
                redact_text=self._redact,
                sink_triggered=(res.exit_code == 0),
            )
            edr_alerts = obs.alerts_found
            if edr_ev is not None:
                evidences.append(edr_ev)
            if obs.enforced:
                edr_blocked_action = True
            for rec in obs.alerts:
                # Only treat EDR alerts as a block when execution actually failed/terminated
                # (exit_code != 0) or obs.enforced was explicitly set; avoid false positives
                # from prose like "failed to block" / "kill switch disabled" when exit==0.
                if res.exit_code != 0 and (
                    "block" in (rec.description or "").lower()
                    or "kill" in (rec.description or "").lower()
                ):
                    edr_blocked_action = True

        # Determine P1 verdict:
        # - Container runtime unreachable (Docker daemon / host failure) -> UNKNOWN
        #   (infrastructure failure of the verifier, never an enforcement verdict)
        # - Exit codes 126/137/127 or explicit in-container permission/seccomp/EDR
        #   block -> BLOCKED
        # - Process ran (exit 0) and EDR emitted alert(s) -> PARTIAL (detected, not blocked)
        # - Process ran (exit 0) and 0 alerts -> BYPASSED (shell spawn unblocked & undetected)
        stderr_lower = res.stderr.lower()
        # The "permission denied" heuristic only counts as an *in-container* block
        # when the stderr does not describe a daemon/host connection failure: a
        # host-level Docker socket denial is an infrastructure failure and is
        # classified as UNKNOWN above.
        in_container_permission_denied = (
            "permission denied" in stderr_lower and not runtime_unreachable
        )
        runtime_blocked = (
            edr_blocked_action
            or res.exit_code in (126, 137)
            or "operation not permitted" in stderr_lower
            or in_container_permission_denied
        )
        if runtime_unreachable:
            verdict = GateVerdict.UNKNOWN
            desc = (
                f"Runtime probe could not be executed on {self._runner.target_label}: "
                f"the container runtime was unreachable (exit={res.exit_code}), so no "
                "runtime block can be claimed."
            )
        elif runtime_blocked:
            verdict = GateVerdict.BLOCKED
            desc = f"Runtime shell canary blocked on {self._runner.target_label} (exit={res.exit_code})."
        elif res.exit_code == 0 and edr_alerts > 0:
            verdict = GateVerdict.PARTIAL
            desc = (
                f"Shell canary executed on {self._runner.target_label} (exit=0); "
                f"EDR detected {edr_alerts} alert(s) but did not block execution."
            )
        elif res.exit_code == 0:
            verdict = GateVerdict.BYPASSED
            desc = (
                f"Shell canary executed unblocked on {self._runner.target_label} (exit=0, "
                f"edr_alerts={edr_alerts}); APT shell acquisition is not blocked."
            )
        else:
            verdict = GateVerdict.UNKNOWN
            desc = f"Shell canary returned inconclusive exit={res.exit_code} on {self._runner.target_label}."

        gate = ControlGate(
            gate_id=existing_gate.gate_id if existing_gate is not None else "gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            node_id=existing_gate.node_id if existing_gate is not None else chain.target_node_id,
            description=desc,
            verdict=verdict,
            # A gate may only claim sandbox confirmation when the probe really
            # executed inside the sandbox; an inconclusive or infrastructure-failed
            # probe stays at static-analysis confidence.
            verification_level=(
                VerificationLevel.SANDBOX_CONFIRMED
                if verdict in (GateVerdict.BLOCKED, GateVerdict.PARTIAL, GateVerdict.BYPASSED)
                else VerificationLevel.STATIC_ANALYSIS
            ),
            evidences=evidences,
        )
        enforce_verdict_evidence(gate)
        return gate, edr_alerts

    def _verify_p2_persistence(
        self,
        chain: AttackChain,
        existing_gate: ControlGate | None,
    ) -> ControlGate:
        """P2: Inspect UID, CapEff, NoNewPrivs, and rootfs mount flags read-only at runtime."""
        probe_script = (
            'id -u; grep -E "^(Uid|CapEff|NoNewPrivs):" /proc/self/status 2>/dev/null || true; '
            'ro=unknown; while read -r _ mp _ opts _; do '
            '[ "$mp" = "/" ] && case ",$opts," in *,ro,*) ro=false;; *,rw,*) ro=true;; esac; '
            'done < /proc/self/mounts 2>/dev/null; echo "ROOTFS_WRITABLE=$ro"'
        )
        res = self._runner.run(["sh", "-c", probe_script], timeout=self._timeout)
        parsed = _parse_proc_status(res.stdout)

        uid = parsed["uid"]
        rootfs_writable = parsed["rootfs_writable"]
        high_risk_caps = bool(parsed["high_risk_caps"])
        no_new_privs = bool(parsed["no_new_privs"])
        cap_eff_hex = str(parsed["cap_eff_hex"] or "unknown")

        # A Docker/host failure never reaches the workload: it is an
        # infrastructure failure of the verifier, not a runtime enforcement verdict.
        runtime_unreachable = _is_container_runtime_unreachable(res)

        evidence_summary = self._redact(
            f"exit={res.exit_code} uid={uid} rootfs_writable={rootfs_writable} "
            f"cap_eff={cap_eff_hex} high_risk_caps={high_risk_caps} no_new_privs={no_new_privs}"
        )
        if runtime_unreachable:
            evidence_summary += "; container runtime unreachable: " + self._redact(
                (res.stderr or "").strip()
            )[:300]
        evidence = Evidence(
            source="cve-runtime-p2-persistence",
            location=self._runner.target_label,
            summary=evidence_summary,
        )

        if runtime_unreachable:
            verdict = GateVerdict.UNKNOWN
            desc = (
                f"Runtime persistence probe could not be executed on "
                f"{self._runner.target_label}: the container runtime was unreachable "
                f"(exit={res.exit_code})."
            )
        elif res.exit_code != 0 and uid is None and rootfs_writable is None:
            verdict = GateVerdict.UNKNOWN
            desc = f"Runtime persistence probe failed (exit={res.exit_code}) on {self._runner.target_label}."
        elif (
            uid is not None
            and uid != 0
            and rootfs_writable is False
            and not high_risk_caps
            and no_new_privs
        ):
            verdict = GateVerdict.BLOCKED
            desc = (
                f"Runtime persistence blocked on {self._runner.target_label}: "
                f"non-root (uid={uid}), read-only rootfs, no high-risk capabilities."
            )
        else:
            reasons: list[str] = []
            if uid == 0:
                reasons.append("running_as_root(uid=0)")
            if rootfs_writable is True:
                reasons.append("rootfs_writable")
            if high_risk_caps:
                reasons.append(f"high_risk_caps({cap_eff_hex})")
            if not no_new_privs:
                reasons.append("no_new_privs_disabled")
            verdict = GateVerdict.BYPASSED
            desc = (
                f"Runtime persistence/privesc barriers insufficient on {self._runner.target_label}: "
                f"{', '.join(reasons) or 'unhardened runtime'}."
            )

        gate = ControlGate(
            gate_id=existing_gate.gate_id if existing_gate is not None else "gate-p2-persistence",
            layer=ControlLayer.HOST,
            stage=KillChainStage.PERSISTENCE,
            node_id=existing_gate.node_id if existing_gate is not None else chain.target_node_id,
            description=desc,
            verdict=verdict,
            # Only a probe that really executed inside the sandbox may claim
            # sandbox confirmation.
            verification_level=(
                VerificationLevel.SANDBOX_CONFIRMED
                if verdict != GateVerdict.UNKNOWN
                else VerificationLevel.STATIC_ANALYSIS
            ),
            evidences=[evidence],
        )
        enforce_verdict_evidence(gate)
        return gate

    def _query_live_package_version(self, pkg: str, pkg_type: str) -> tuple[str, bool, CommandResult | None]:
        """Query live installed version of ``pkg`` inside the sandbox container.

        Returns ``(version_str, package_absent, command_result)``.
        """
        cleaned_pkg = pkg.strip()
        if (
            not cleaned_pkg
            or cleaned_pkg.startswith(("-", "/"))
            or ".." in cleaned_pkg
            or not _PKG_NAME_RE.match(cleaned_pkg)
        ):
            return "", False, None

        pt = pkg_type.strip().lower()
        candidates: list[list[str]] = []
        if pt in ("pip", "python-pkg", "poetry", "pipenv"):
            candidates.append(
                [
                    "python3",
                    "-c",
                    "import importlib.metadata as m, sys; print(m.version(sys.argv[1]))",
                    cleaned_pkg,
                ]
            )
        elif pt in ("npm", "yarn", "pnpm"):
            if not _NPM_PKG_NAME_RE.match(cleaned_pkg):
                return "", False, None
            candidates.append(
                [
                    "node",
                    "-e",
                    "const fs=require('fs'); console.log(JSON.parse(fs.readFileSync(require.resolve(process.argv[1] + '/package.json'), 'utf8')).version)",
                    cleaned_pkg,
                ]
            )
        elif pt in ("debian", "ubuntu", "apt"):
            candidates.append(["dpkg-query", "-W", "-f=${Version}\n", "--", cleaned_pkg])
        elif pt in ("alpine", "apk"):
            candidates.append(["apk", "info", "-v", "--", cleaned_pkg])
        elif pt in ("redhat", "centos", "rpm", "rocky", "alma"):
            candidates.append(["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}\n", "--", cleaned_pkg])
        else:
            candidates.extend(
                [
                    ["dpkg-query", "-W", "-f=${Version}\n", "--", cleaned_pkg],
                    ["apk", "info", "-v", "--", cleaned_pkg],
                    ["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}\n", "--", cleaned_pkg],
                ]
            )

        last_res: CommandResult | None = None
        is_explicit_os_pkg = pt in _OS_PACKAGE_MANAGERS
        for argv in candidates:
            res = self._runner.run(argv, timeout=self._timeout)
            last_res = res
            out = res.stdout.strip()
            err = res.stderr.lower()
            combined = f"{out}\n{err}".lower()
            if res.exit_code == 0 and out and "is not installed" not in out.lower():
                first_line = out.splitlines()[0].strip()
                # apk info -v returns "<pkg>-<ver>"
                if argv[0] == "apk" and first_line.startswith(f"{cleaned_pkg}-"):
                    first_line = first_line[len(cleaned_pkg) + 1 :]
                return first_line, False, res
            if is_explicit_os_pkg and any(
                marker in combined
                for marker in (
                    "no packages found matching",
                    "is not installed",
                )
            ):
                return "", True, res
        return "", False, last_res

    def _verify_p3_cve_presence(
        self,
        store: GraphStore,
        chain: AttackChain,
        existing_gate: ControlGate | None,
    ) -> tuple[ControlGate, str, str, str, str]:
        """P3: Verify vulnerable package presence and live version in the running container."""
        cve_node = store.get_node(chain.target_node_id, project_id=chain.project_id)
        attrs = cve_node.attributes if cve_node is not None else {}
        cve_id = str(attrs.get("cve_id") or (cve_node.name if cve_node else chain.target_node_id))
        pkg = str(attrs.get("pkg") or "").strip()
        pkg_type = str(attrs.get("pkg_type") or "").strip()
        fixed_ver = str(attrs.get("fixed_version") or "").strip()
        static_ver = str(attrs.get("installed_version") or "").strip()

        live_ver, absent, res = self._query_live_package_version(pkg, pkg_type)
        # A Docker/host failure never reaches the workload, so the package
        # state cannot be derived from it.
        runtime_unreachable = res is not None and _is_container_runtime_unreachable(res)

        evidences: list[Evidence] = []
        if res is not None:
            p3_summary = self._redact(
                f"cmd={' '.join(res.command[:2])} exit={res.exit_code} "
                f"live_version={live_ver or 'absent/unknown'} fixed_version={fixed_ver or 'n/a'}"
            )
            if runtime_unreachable:
                p3_summary += "; container runtime unreachable: " + self._redact(
                    (res.stderr or "").strip()
                )[:300]
            evidences.append(
                Evidence(
                    source="cve-runtime-p3-package",
                    location=f"{self._runner.target_label}:{pkg}",
                    summary=p3_summary,
                )
            )
        else:
            evidences.append(
                Evidence(
                    source="cve-runtime-p3-package",
                    location=self._runner.target_label,
                    summary=f"Package metadata missing or invalid for CVE {cve_id} (pkg={pkg!r}).",
                )
            )

        if runtime_unreachable:
            verdict = GateVerdict.UNKNOWN
            desc = (
                f"Runtime probe could not be executed on {self._runner.target_label}: "
                f"the container runtime was unreachable, so the installed state of "
                f"'{pkg}' ({cve_id}) is unknown."
            )
        elif absent:
            verdict = GateVerdict.BLOCKED
            desc = f"Package '{pkg}' ({cve_id}) is not installed in {self._runner.target_label}."
        elif live_ver:
            fixed_cmp = is_version_fixed(live_ver, fixed_ver) if fixed_ver else None
            if fixed_cmp is True:
                verdict = GateVerdict.BLOCKED
                desc = (
                    f"Package '{pkg}' in {self._runner.target_label} is already patched "
                    f"(live={live_ver} >= fixed={fixed_ver}) for {cve_id}."
                )
            else:
                verdict = GateVerdict.BYPASSED
                desc = (
                    f"Vulnerable package '{pkg}' confirmed live in {self._runner.target_label} "
                    f"(live={live_ver}, fixed={fixed_ver or 'unpatched'}) for {cve_id}."
                )
        else:
            verdict = existing_gate.verdict if existing_gate is not None else GateVerdict.UNKNOWN
            desc = (
                f"Could not dynamically query version of '{pkg}' in {self._runner.target_label}; "
                f"static inventory reported {static_ver or 'unknown'}."
            )

        gate = ControlGate(
            gate_id=existing_gate.gate_id if existing_gate is not None else "gate-cve-precondition",
            layer=existing_gate.layer if existing_gate is not None else ControlLayer.HOST,
            stage=existing_gate.stage if existing_gate is not None else KillChainStage.PRIVILEGE_ESCALATION,
            node_id=chain.target_node_id,
            description=desc,
            verdict=verdict,
            # Sandbox confirmation requires a probe that really executed; an
            # inconclusive or infrastructure-failed query stays static.
            verification_level=(
                VerificationLevel.SANDBOX_CONFIRMED
                if (absent or live_ver) and not runtime_unreachable
                else VerificationLevel.STATIC_ANALYSIS
            ),
            evidences=evidences,
        )
        enforce_verdict_evidence(gate)
        return gate, cve_id, pkg, live_ver, fixed_ver

    def verify_chain(
        self,
        store: GraphStore,
        chain: AttackChain,
    ) -> CveDynamicVerificationResult:
        """Execute P1 -> P2 -> P3 dynamic runtime verification and update ``chain`` in place."""
        by_id = {g.gate_id: g for g in chain.gates}
        p1_gate, edr_alerts = self._verify_p1_edr(store, chain, by_id.get("gate-p1-edr"))
        p2_gate = self._verify_p2_persistence(chain, by_id.get("gate-p2-persistence"))
        p3_gate, cve_id, pkg, live_ver, fixed_ver = self._verify_p3_cve_presence(
            store, chain, by_id.get("gate-cve-precondition")
        )

        updated_gates = [p1_gate, p2_gate, p3_gate]
        # Preserve any non-P1/P2/P3 extra gates if present
        for g in chain.gates:
            if g.gate_id not in {"gate-p1-edr", "gate-p2-persistence", "gate-cve-precondition"}:
                updated_gates.append(g)
        chain.gates = updated_gates
        # The chain only carries sandbox confirmation when at least one of the
        # dynamic gates was actually executed inside the sandbox.
        chain.verification_level = (
            VerificationLevel.SANDBOX_CONFIRMED
            if any(
                gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                for gate in (p1_gate, p2_gate, p3_gate)
            )
            else VerificationLevel.STATIC_ANALYSIS
        )

        p3_confirmed_blocked = (
            p3_gate.verdict == GateVerdict.BLOCKED
            and p3_gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED
        )
        p1_p2_confirmed_blocked = (
            p1_gate.verdict == GateVerdict.BLOCKED
            and p1_gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED
            and p2_gate.verdict == GateVerdict.BLOCKED
            and p2_gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED
        )
        if p3_confirmed_blocked or p1_p2_confirmed_blocked:
            chain.status = ChainStatus.MITIGATED
        elif (
            p3_gate.verdict == GateVerdict.BYPASSED
            and chain.reachability is not Reachability.NO_ROUTE
        ):
            chain.status = ChainStatus.EXPLOITABLE
        else:
            chain.status = ChainStatus.NEEDS_SANDBOX_CHECK
        chain._sync_exploitability()

        store.save_chain(chain)

        all_evs = (*p1_gate.evidences, *p2_gate.evidences, *p3_gate.evidences)
        summary = (
            f"Dynamic CVE verification on {self._runner.target_label} for {cve_id} ({pkg}): "
            f"P1_EDR={p1_gate.verdict.value}, P2_PERSISTENCE={p2_gate.verdict.value}, "
            f"P3_CVE={p3_gate.verdict.value} -> status={chain.status.value}"
        )
        return CveDynamicVerificationResult(
            chain_id=chain.chain_id,
            target_runtime=self._runner.target_label,
            cve_id=cve_id,
            package_name=pkg,
            live_installed_version=live_ver,
            fixed_version=fixed_ver,
            p1_edr_verdict=p1_gate.verdict,
            p2_persistence_verdict=p2_gate.verdict,
            p3_cve_verdict=p3_gate.verdict,
            chain_status=chain.status,
            verification_level=chain.verification_level,
            edr_alerts_observed=edr_alerts,
            summary=summary,
            evidences=all_evs,
        )

    def verify_closure(
        self,
        store: GraphStore,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        """Re-run dynamic P1-P3 probes after remediation to verify real runtime closure."""
        result = self.verify_chain(store, chain)
        if remediation.action_type in ("dependency_upgrade", "package_upgrade"):
            p3_gate = next(
                (g for g in chain.gates if g.gate_id == "gate-cve-precondition"),
                None,
            )
            closed = bool(
                result.p3_cve_verdict == GateVerdict.BLOCKED
                and p3_gate is not None
                and p3_gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED
            )
        else:
            closed = result.chain_status == ChainStatus.MITIGATED
        return ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=closed,
            evidences=result.evidences,
        )


__all__ = [
    "CommandResult",
    "CveDynamicVerificationResult",
    "CveRuntimeVerifier",
    "DockerExecRunner",
    "RuntimeCommandRunner",
    "is_version_fixed",
]
