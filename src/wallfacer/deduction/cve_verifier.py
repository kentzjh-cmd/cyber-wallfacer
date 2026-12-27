"""White-box reachability and runtime precondition verification for system & component CVEs.

Unlike black-box exploit scanners that fire destructive payloads against every
SCA/OS CVE, Cyber Wallfacer verifies system and third-party component CVEs
using defender transparency:

1. **Code dependency reachability** (for language packages such as Python, Go,
   JS/TS, Java): inspects local workspace source files to determine whether the
   vulnerable package is actually imported/referenced in application code
   (``reachable_in_code`` vs ``unused_in_code``).
2. **Runtime & exposure preconditions** (for OS, container, and middleware
   CVEs): evaluates workload exposure (``NETWORK_ENTRY`` / ``INGRESS_ROUTE``),
   container/host privilege posture, failing ``BASELINE_CONTROL`` nodes, and
   ``EDR`` enforcement mode (``block`` vs ``detect_only``).
3. **Evidence-backed AttackChain synthesis**: emits standard ``AttackChain``
   objects anchored at ``VULNERABILITY`` nodes with ``enforce_verdict_evidence``
   applied to every gate, ready for package/dependency upgrade closure planning.
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.deduction.policies import PASSING_BASELINE_STATUSES, evaluate_edr_posture
from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_stale_snapshot, is_suppressed
from wallfacer.models import (
    AttackChain,
    AuditIntent,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityNode,
    VerificationLevel,
)

_SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
_LANG_PKG_CLASSES: frozenset[str] = frozenset({"lang-pkgs", "language", "dependency", "library"})
_LANG_PKG_TYPES: frozenset[str] = frozenset(
    {"pip", "python-pkg", "poetry", "pipenv", "gomod", "npm", "yarn", "pnpm", "jar", "pom", "gradle"}
)
_SOURCE_EXTS: frozenset[str] = frozenset({".py", ".go", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt"})
_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist", "build", "runs"}
)
_MAX_SCAN_FILES = 2000
_MAX_FILE_BYTES = 256 * 1024


@dataclass(frozen=True, slots=True)
class CveAssessment:
    """Structured reachability and runtime precondition verdict for one CVE node."""

    cve_node_id: str
    cve_id: str
    package_name: str
    installed_version: str
    fixed_version: str
    severity: str
    category: str  # "dependency" | "system"
    workload_node_id: str
    exposed: bool
    reachability_status: str  # "reachable_in_code" | "unused_in_code" | "runtime_precondition_met" | "mitigated_by_runtime" | "unverified"
    preconditions_met: tuple[str, ...]
    mitigations: tuple[str, ...]
    evidences: tuple[Evidence, ...]


def _is_dependency_cve(node: SecurityNode) -> bool:
    pkg_class = str(node.attributes.get("pkg_class") or "").strip().lower()
    pkg_type = str(node.attributes.get("pkg_type") or "").strip().lower()
    target = str(node.attributes.get("target") or "").strip().lower()
    if pkg_class in _LANG_PKG_CLASSES or pkg_type in _LANG_PKG_TYPES:
        return True
    return any(
        hint in target
        for hint in ("requirements.txt", "pyproject.toml", "go.mod", "package-lock.json", "pom.xml", "yarn.lock")
    )


_PY_DIST_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "pyjwt": ("jwt",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "python-dateutil": ("dateutil",),
    "python-jose": ("jose",),
    "psycopg2-binary": ("psycopg2",),
    "opencv-python": ("cv2",),
}


def _package_import_patterns(package_name: str) -> list[re.Pattern[str]]:
    cleaned = package_name.strip()
    if not cleaned:
        return []
    candidates: list[str] = [cleaned]
    if "-" in cleaned:
        candidates.append(cleaned.replace("-", "_"))
    if "/" in cleaned:
        candidates.append(cleaned.rsplit("/", 1)[-1])
    if ":" in cleaned:
        # Maven groupId:artifactId -> groupId or artifactId
        parts = [p for p in cleaned.split(":") if p]
        candidates.extend(parts)
    aliases = _PY_DIST_IMPORT_ALIASES.get(cleaned.lower())
    if aliases:
        candidates.extend(aliases)

    patterns: list[re.Pattern[str]] = []
    seen: set[str] = set()
    for token in candidates:
        t = token.strip()
        if not t or len(t) < 2 or t.lower() in seen:
            continue
        seen.add(t.lower())
        esc = re.escape(t)
        # Matches Python import/from, JS/TS require/import/dynamic import, Go quoted import, Java import
        patterns.append(
            re.compile(
                rf"(?:^\s*(?:from|import)\s+{esc}\b|"
                rf"\brequire\(\s*['\"][^'\"]*{esc}[^'\"]*['\"]\s*\)|"
                rf"\bfrom\s+['\"][^'\"]*{esc}[^'\"]*['\"]|"
                rf"\bimport\s*(?:\(\s*)?['\"][^'\"]*{esc}[^'\"]*['\"]|"
                rf"^\s*\"(?:[^\"/]*/)*{esc}\"|"
                rf"^\s*import\s+[\w.]*{esc}\b)",
                re.MULTILINE | re.IGNORECASE,
            )
        )
    return patterns


def _iter_source_files(
    code_roots: Sequence[str | Path],
) -> tuple[list[tuple[Path, Path]], bool]:
    """Collect ``(root, file_path)`` pairs using relative ``_SKIP_DIRS`` pruning and symlink confinement."""
    collected: list[tuple[Path, Path]] = []
    truncated = False
    for raw_root in code_roots:
        root = Path(raw_root)
        if not root.exists():
            continue
        try:
            root_resolved = root.resolve()
        except OSError:
            continue
        if root.is_file():
            if root.suffix.lower() in _SOURCE_EXTS:
                collected.append((root, root))
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            dp = Path(dirpath)
            for fname in sorted(filenames):
                if len(collected) >= _MAX_SCAN_FILES:
                    truncated = True
                    break
                fpath = dp / fname
                if fpath.suffix.lower() not in _SOURCE_EXTS:
                    continue
                try:
                    resolved = fpath.resolve()
                    if resolved != root_resolved and root_resolved not in resolved.parents:
                        continue
                    rel_parts = fpath.relative_to(root).parts
                except (OSError, ValueError):
                    continue
                if any(part in _SKIP_DIRS for part in rel_parts):
                    continue
                collected.append((root, fpath))
            if truncated:
                break
        if truncated:
            break
    return collected, truncated


def check_package_code_reachability(
    package_name: str,
    code_roots: Sequence[str | Path],
    *,
    _precomputed_files: tuple[list[tuple[Path, Path]], bool] | None = None,
) -> tuple[bool | None, tuple[Evidence, ...]]:
    """Scan local source files to verify whether ``package_name`` is actually imported in code.

    Returns ``(True, evidences)`` when an import/reference is found, ``(False, ())`` when all
    files were scanned with no match, and ``(None, ())`` when scanning stopped at
    ``_MAX_SCAN_FILES`` without finding a match (inconclusive / truncated).
    """
    patterns = _package_import_patterns(package_name)
    if not patterns or not code_roots:
        return False, ()

    files, truncated = (
        _precomputed_files if _precomputed_files is not None else _iter_source_files(code_roots)
    )
    evidences: list[Evidence] = []
    scanned = 0
    for root, fpath in files:
        if scanned >= _MAX_SCAN_FILES:
            truncated = True
            break
        try:
            if fpath.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        for pat in patterns:
            match = pat.search(text)
            if match is None:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            line_text = text.splitlines()[line_no - 1].strip()[:140]
            rel_loc = f"{fpath.name}:{line_no}"
            try:
                if root.is_dir():
                    rel_loc = f"{fpath.relative_to(root).as_posix()}:{line_no}"
            except ValueError:
                pass
            evidences.append(
                Evidence(
                    source="cve-code-reachability",
                    location=rel_loc,
                    summary=f"Package '{package_name}' imported/referenced: {line_text}",
                )
            )
            return True, tuple(evidences)
    if truncated or scanned == 0:
        # Inconclusive when scan truncated or zero supported source files existed
        # (e.g. PHP/Ruby/Rust/C# repos outside _SOURCE_EXTS).
        return None, ()
    return False, ()


def _find_host_workload(
    store: GraphStore,
    cve_node_id: str,
    project_id: str,
) -> SecurityNode | None:
    for edge in store.incoming(cve_node_id, project_id=project_id):
        rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
        if rel == RelationType.HAS_VULNERABILITY.value:
            src = store.get_node(edge.source_id, project_id=project_id)
            if src is not None and src.node_type in (NodeType.CONTAINER, NodeType.HOST):
                return src
    return None


def _is_workload_exposed(
    store: GraphStore,
    workload_id: str,
    project_id: str,
    *,
    min_confidence: float = 0.75,
) -> tuple[bool, list[str]]:
    paths = store.find_backward_paths(
        workload_id,
        project_id=project_id,
        max_depth=6,
        min_confidence=min_confidence,
    )
    for path in paths:
        for nid in path:
            node = store.get_node(nid, project_id=project_id)
            if node is not None and node.node_type in (
                NodeType.NETWORK_ENTRY,
                NodeType.INGRESS_ROUTE,
            ):
                return True, list(path)
    return False, [workload_id]


_LOCKFILE_BASENAMES = frozenset(
    {
        "composer.lock",
        "composer.json",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "requirements.txt",
        "poetry.lock",
        "pipfile.lock",
        "go.sum",
        "go.mod",
        "cargo.lock",
        "cargo.toml",
        "gemfile.lock",
        "pom.xml",
        "build.gradle",
    }
)


def _find_first_party_target(
    target: str,
    code_roots: Sequence[str | Path],
) -> Path | None:
    """Return a confined workspace path when a CVE targets a first-party source file directly."""
    cleaned = target.strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or ".." in Path(cleaned).parts:
        return None
    if Path(cleaned).name.lower() in _LOCKFILE_BASENAMES:
        return None
    for raw_root in code_roots:
        try:
            root = Path(raw_root).resolve()
            candidate = (root / cleaned).resolve()
            if root in candidate.parents and candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


_WEBROOT_PREFIXES = ("htdocs/", "www/", "public/", "webroot/")


def _derive_cve_entry_point(cve_node: SecurityNode, fallback: str) -> str:
    """Derive a concrete HTTP entry path from a CVE node's ``target`` when available."""
    raw = str(cve_node.attributes.get("target") or "").strip().replace("\\", "/")
    if not raw or raw.startswith("/") or ".." in Path(raw).parts:
        return fallback
    if Path(raw).name.lower() in _LOCKFILE_BASENAMES:
        return fallback
    cleaned = raw.lstrip("./")
    lower = cleaned.lower()
    for prefix in _WEBROOT_PREFIXES:
        if lower.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break
    if not cleaned:
        return fallback
    return "/" + cleaned.lstrip("/")


def assess_cve_node(
    store: GraphStore,
    cve_node: SecurityNode,
    *,
    project_id: str = "default",
    code_roots: Sequence[str | Path] = (),
    min_confidence: float = 0.75,
    _precomputed_files: tuple[list[tuple[Path, Path]], bool] | None = None,
) -> CveAssessment:
    """Evaluate white-box code reachability and runtime preconditions for one CVE node."""
    cve_id = str(cve_node.attributes.get("cve_id") or cve_node.name)
    pkg = str(cve_node.attributes.get("pkg") or "").strip()
    installed_ver = str(cve_node.attributes.get("installed_version") or "").strip()
    fixed_ver = str(cve_node.attributes.get("fixed_version") or "").strip()
    severity = str(cve_node.attributes.get("severity") or "UNKNOWN").strip().upper()
    category = "dependency" if _is_dependency_cve(cve_node) else "system"

    workload = _find_host_workload(store, cve_node.node_id, project_id)
    workload_id = workload.node_id if workload is not None else cve_node.node_id

    exposed = False
    preconditions: list[str] = []
    mitigations: list[str] = []
    evidences: list[Evidence] = []

    if workload is not None:
        exposed, entry_path = _is_workload_exposed(
            store, workload.node_id, project_id, min_confidence=min_confidence
        )
        if exposed:
            preconditions.append("workload_externally_exposed")
            evidences.append(
                Evidence(
                    source="cve-exposure-graph",
                    location=" -> ".join(entry_path),
                    summary=f"Workload '{workload.node_id}' is reachable from external/ingress entry.",
                )
            )
        else:
            mitigations.append("workload_not_externally_exposed")

        if bool(workload.attributes.get("privileged")):
            preconditions.append("privileged_runtime")
            evidences.append(
                Evidence(
                    source="cve-runtime-precondition",
                    location=workload.node_id,
                    summary=f"Workload '{workload.node_id}' runs with privileged=true.",
                )
            )

        # Inspect baseline controls & EDR posture on the workload blast radius
        blast = store.find_blast_radius(
            workload.node_id,
            project_id=project_id,
            max_depth=4,
            min_confidence=min_confidence,
        )
        baselines = [n for n in blast if n.node_type == NodeType.BASELINE_CONTROL]
        failed_baselines = [
            b
            for b in baselines
            if str(b.attributes.get("status", "")).lower() not in PASSING_BASELINE_STATUSES
        ]
        if failed_baselines:
            preconditions.append("baseline_controls_failed")
            evidences.append(
                Evidence(
                    source="cve-runtime-precondition",
                    location=failed_baselines[0].node_id,
                    summary=f"{len(failed_baselines)} baseline control(s) failed on '{workload.node_id}'.",
                )
            )
        elif baselines:
            mitigations.append("baseline_controls_hardened")

        edr_agents = [n for n in blast if n.node_type == NodeType.EDR_AGENT]
        edr_policies = [n for n in blast if n.node_type == NodeType.EDR_POLICY]
        edr_posture = evaluate_edr_posture(
            store,
            project_id,
            edr_agents,
            fallback_policies=edr_policies,
            min_confidence=min_confidence,
        )
        if edr_posture.enforcement_mode == "block":
            mitigations.append("edr_block_enforced")
            evidences.append(
                Evidence(
                    source="cve-edr-posture",
                    location=edr_posture.blocking_policy.node_id
                    if edr_posture.blocking_policy is not None
                    else workload.node_id,
                    summary=f"EDR enforcement mode is 'block' on '{workload.node_id}'.",
                )
            )
        else:
            preconditions.append(f"edr_{edr_posture.enforcement_mode}")

    # Determine reachability status
    reachability_status = "unverified"
    raw_target = str(cve_node.attributes.get("target") or "").strip()
    first_party_target = (
        _find_first_party_target(raw_target, code_roots) if raw_target and code_roots else None
    )
    if first_party_target is not None:
        reachability_status = "reachable_in_code"
        preconditions.append("target_file_present_in_source")
        evidences.append(
            Evidence(
                source="cve-code-reachability",
                location=raw_target,
                summary=(
                    f"CVE {cve_id} targets first-party source file '{raw_target}' "
                    f"present in workspace (package '{pkg or 'app'}'); requires precondition verification."
                ),
            )
        )
    elif category == "dependency" and pkg and code_roots:
        imported, code_evs = check_package_code_reachability(
            pkg, code_roots, _precomputed_files=_precomputed_files
        )
        if imported is True:
            reachability_status = "reachable_in_code"
            preconditions.append("package_imported_in_source")
            evidences.extend(code_evs)
        elif imported is False:
            reachability_status = "unused_in_code"
            mitigations.append("package_not_imported_in_source")
            evidences.append(
                Evidence(
                    source="cve-code-reachability",
                    location=cve_node.node_id,
                    summary=(
                        f"Package '{pkg}' ({cve_id}) was not found imported in scanned workspace "
                        "source files; downgraded as unused dependency."
                    ),
                )
            )
        else:
            reachability_status = "unverified"
            evidences.append(
                Evidence(
                    source="cve-code-reachability",
                    location=cve_node.node_id,
                    summary=(
                        f"Source scan for package '{pkg}' ({cve_id}) reached the "
                        f"{_MAX_SCAN_FILES}-file limit without a match; reachability unverified."
                    ),
                )
            )
    else:
        if exposed or "privileged_runtime" in preconditions or "baseline_controls_failed" in preconditions:
            reachability_status = "runtime_precondition_met"
        elif "workload_not_externally_exposed" in mitigations and (
            "edr_block_enforced" in mitigations or "baseline_controls_hardened" in mitigations
        ):
            reachability_status = "mitigated_by_runtime"
            evidences.append(
                Evidence(
                    source="cve-runtime-precondition",
                    location=workload_id,
                    summary=(
                        f"CVE {cve_id} on '{workload_id}' lacks external exposure and is "
                        f"mitigated by runtime controls ({', '.join(mitigations)})."
                    ),
                )
            )

    if not evidences:
        evidences.append(
            Evidence(
                source="cve-inventory",
                location=cve_node.node_id,
                summary=f"{cve_id} ({severity}) in package '{pkg or 'unknown'}' ({installed_ver or 'unknown'})",
            )
        )

    return CveAssessment(
        cve_node_id=cve_node.node_id,
        cve_id=cve_id,
        package_name=pkg,
        installed_version=installed_ver,
        fixed_version=fixed_ver,
        severity=severity,
        category=category,
        workload_node_id=workload_id,
        exposed=exposed,
        reachability_status=reachability_status,
        preconditions_met=tuple(preconditions),
        mitigations=tuple(mitigations),
        evidences=tuple(evidences),
    )


def deduce_cve_chains(
    store: GraphStore,
    *,
    project_id: str = "default",
    code_roots: Sequence[str | Path] = (),
    min_severity: str = "HIGH",
    min_confidence: float = 0.75,
) -> list[AttackChain]:
    """Deduce evidence-backed AttackChains anchored at system/component CVE nodes."""
    min_rank = _SEVERITY_ORDER.get(min_severity.strip().upper(), 3)
    cve_nodes = sorted(
        (
            n
            for n in store.list_nodes(project_id=project_id)
            if n.node_type == NodeType.VULNERABILITY
            and bool(n.attributes.get("cve_id"))
            and not n.node_id.startswith("vuln:sink")
            and not is_suppressed(n)
            and not is_stale_snapshot(n)
        ),
        key=lambda n: n.node_id,
    )

    precomputed_files = _iter_source_files(code_roots) if code_roots else None
    chains: list[AttackChain] = []
    for cve_node in cve_nodes:
        sev = str(cve_node.attributes.get("severity") or "UNKNOWN").strip().upper()
        if _SEVERITY_ORDER.get(sev, 0) < min_rank:
            continue

        assessment = assess_cve_node(
            store,
            cve_node,
            project_id=project_id,
            code_roots=code_roots,
            min_confidence=min_confidence,
            _precomputed_files=precomputed_files,
        )
        workload = _find_host_workload(store, cve_node.node_id, project_id)
        blast_nodes = (
            store.find_blast_radius(
                workload.node_id,
                project_id=project_id,
                max_depth=6,
                min_confidence=min_confidence,
            )
            if workload is not None
            else []
        )
        crown_jewels = sorted(
            n.node_id for n in blast_nodes if n.node_type == NodeType.CROWN_JEWEL
        )
        if crown_jewels or sev == "CRITICAL":
            impact = ImpactLevel.CRITICAL
        elif sev == "HIGH":
            impact = ImpactLevel.HIGH
        else:
            impact = ImpactLevel.MEDIUM

        path_ids = (
            [assessment.workload_node_id, cve_node.node_id]
            if assessment.workload_node_id != cve_node.node_id
            else [cve_node.node_id]
        )
        if assessment.exposed and workload is not None:
            _, entry_path = _is_workload_exposed(
                store, workload.node_id, project_id, min_confidence=min_confidence
            )
            path_ids = [*entry_path, cve_node.node_id]

        if assessment.reachability_status in ("unused_in_code", "mitigated_by_runtime"):
            gate = ControlGate(
                gate_id="gate-cve-reachability",
                layer=ControlLayer.CODE if assessment.category == "dependency" else ControlLayer.HOST,
                stage=(
                    KillChainStage.INITIAL_ACCESS
                    if assessment.category == "dependency"
                    else KillChainStage.PRIVILEGE_ESCALATION
                ),
                node_id=cve_node.node_id,
                description=(
                    f"CVE {assessment.cve_id} ({assessment.package_name}) mitigated: "
                    f"{assessment.reachability_status}"
                ),
                verdict=GateVerdict.BLOCKED,
                verification_level=VerificationLevel.STATIC_ANALYSIS,
                evidences=list(assessment.evidences),
            )
            enforce_verdict_evidence(gate)
            chains.append(
                AttackChain(
                    chain_id=f"{project_id}:{cve_node.node_id}:cve",
                    project_id=project_id,
                    target_node_id=cve_node.node_id,
                    anchor_node_id=cve_node.node_id,
                    path_node_ids=path_ids,
                    blast_radius_node_ids=sorted(n.node_id for n in blast_nodes),
                    impact_level=impact,
                    crown_jewel_ids=crown_jewels,
                    status=ChainStatus.MITIGATED,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                    gates=[gate],
                )
            )
            continue

        # Build P1 -> P2 -> P3 APT-blocking gates (Shell/EDR -> Persistence/PrivEsc -> CVE reachability)
        gates: list[ControlGate] = []

        # P1: Runtime EDR / shell-execution blocking gate
        edr_agents = [n for n in blast_nodes if n.node_type == NodeType.EDR_AGENT]
        edr_policies = [n for n in blast_nodes if n.node_type == NodeType.EDR_POLICY]
        edr_posture = evaluate_edr_posture(
            store,
            project_id,
            edr_agents,
            fallback_policies=edr_policies,
            min_confidence=min_confidence,
        )
        edr_blocked = edr_posture.enforcement_mode == "block"
        edr_gate = ControlGate(
            gate_id="gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            node_id=(
                edr_posture.blocking_policy.node_id
                if edr_posture.blocking_policy is not None
                else (edr_agents[0].node_id if edr_agents else assessment.workload_node_id)
            ),
            description=(
                f"EDR block policy is statically configured on '{assessment.workload_node_id}'; "
                "runtime P1 verification is required to confirm shell blocking"
                if edr_blocked
                else (
                    f"No blocking EDR on '{assessment.workload_node_id}' "
                    f"(mode={edr_posture.enforcement_mode}); APT shell execution is not blocked"
                )
            ),
            verdict=GateVerdict.PARTIAL if edr_blocked else GateVerdict.BYPASSED,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
            evidences=[
                Evidence(
                    source="cve-edr-posture",
                    location=assessment.workload_node_id,
                    summary=f"edr_mode={edr_posture.enforcement_mode}, agents={list(edr_posture.agent_ids)}",
                )
            ],
        )
        enforce_verdict_evidence(edr_gate)
        gates.append(edr_gate)

        # P2: Persistence & privilege-escalation barrier (readOnlyRootFilesystem / non-privileged / hardened baseline)
        is_privileged = bool(workload.attributes.get("privileged")) if workload is not None else False
        read_only_fs = (
            bool(
                workload.attributes.get("readonly_rootfs")
                or workload.attributes.get("read_only_root_fs")
            )
            if workload is not None
            else False
        )
        persistence_blocked = (
            not is_privileged
            and read_only_fs
            and "baseline_controls_hardened" in assessment.mitigations
        )
        persistence_gate = ControlGate(
            gate_id="gate-p2-persistence",
            layer=ControlLayer.HOST,
            stage=KillChainStage.PERSISTENCE,
            node_id=assessment.workload_node_id,
            description=(
                f"Workload '{assessment.workload_node_id}' enforces read-only rootfs and hardened baseline "
                "blocking persistence"
                if persistence_blocked
                else (
                    f"Workload '{assessment.workload_node_id}' allows persistence/privesc "
                    f"(privileged={is_privileged}, read_only_root_fs={read_only_fs})"
                )
            ),
            verdict=GateVerdict.BLOCKED if persistence_blocked else GateVerdict.BYPASSED,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
            evidences=[
                Evidence(
                    source="cve-runtime-precondition",
                    location=assessment.workload_node_id,
                    summary=(
                        f"privileged={is_privileged}, read_only_root_fs={read_only_fs}, "
                        f"preconditions={list(assessment.preconditions_met)}"
                    ),
                )
            ],
        )
        enforce_verdict_evidence(persistence_gate)
        gates.append(persistence_gate)

        # P3: CVE reachability / precondition gate
        gate_precond = ControlGate(
            gate_id="gate-cve-precondition",
            layer=ControlLayer.CODE if assessment.category == "dependency" else ControlLayer.HOST,
            stage=(
                KillChainStage.INITIAL_ACCESS
                if assessment.category == "dependency"
                else KillChainStage.PRIVILEGE_ESCALATION
            ),
            node_id=cve_node.node_id,
            description=(
                f"CVE {assessment.cve_id} ({assessment.package_name} "
                f"{assessment.installed_version or ''}) {assessment.reachability_status} "
                f"(static analysis only; runtime reachability unverified): "
                f"{', '.join(assessment.preconditions_met) or 'unverified'}"
            ).strip(),
            verdict=GateVerdict.UNKNOWN,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
            evidences=list(assessment.evidences),
        )
        enforce_verdict_evidence(gate_precond)
        gates.append(gate_precond)

        chain = AttackChain(
            chain_id=f"{project_id}:{cve_node.node_id}:cve",
            project_id=project_id,
            target_node_id=cve_node.node_id,
            anchor_node_id=cve_node.node_id,
            path_node_ids=path_ids,
            blast_radius_node_ids=sorted(n.node_id for n in blast_nodes),
            impact_level=impact,
            crown_jewel_ids=crown_jewels,
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type=f"CVE:{assessment.cve_id}",
                vector=(
                    f"Reachable {assessment.category} package '{assessment.package_name}' "
                    f"({assessment.installed_version or 'unknown'}) on '{assessment.workload_node_id}'"
                ),
                entry_point=_derive_cve_entry_point(cve_node, path_ids[0]),
                expected_indicator=assessment.cve_id,
            ),
            gates=gates,
        )
        chain.refresh_status()
        chains.append(chain)

    return chains


def build_cve_verification_intents(
    assessments: Sequence[CveAssessment],
) -> list[AuditIntent]:
    """Emit non-exploitative call-chain & mitigation ``AuditIntent``s for CVE assessments."""
    from wallfacer.playbooks.cve_playbook import (
        build_cve_call_chain_intent,
        build_cve_mitigation_intent,
    )

    intents: list[AuditIntent] = []
    for idx, assessment in enumerate(assessments):
        chain_id = f"cve:{assessment.cve_id}:{assessment.cve_node_id}"
        if assessment.category == "dependency":
            intents.append(
                build_cve_call_chain_intent(
                    intent_id=f"intent-cve-call-{idx}-{assessment.cve_id}",
                    chain_id=chain_id,
                    package_name=assessment.package_name,
                    cve_id=assessment.cve_id,
                )
            )
        intents.append(
            build_cve_mitigation_intent(
                intent_id=f"intent-cve-mit-{idx}-{assessment.cve_id}",
                chain_id=chain_id,
                package_name=assessment.package_name,
                cve_id=assessment.cve_id,
            )
        )
    return intents


__all__ = [
    "CveAssessment",
    "assess_cve_node",
    "build_cve_verification_intents",
    "check_package_code_reachability",
    "deduce_cve_chains",
]
