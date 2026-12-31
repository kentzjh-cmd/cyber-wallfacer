"""Architecture dependency-layering guard tests enforcing AGENTS.md rules.

Two families of guards live here:

1. **Contract purity** - `models.py` and the package `__init__.py` contracts must stay
   pure standard library (AGENTS.md section 4, "Dependency Layering").
2. **Package-layer dependency ratchet** - the set of package-to-package imports under
   `src/wallfacer/` is frozen as an explicit allowlist, so a new reverse dependency
   cannot be introduced without updating the ratchet deliberately.
   `docs/ARCHITECTURE.md` and AGENTS.md section 4 describe these boundaries; this test
   mechanically enforces them.
"""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parent.parent / "src" / "wallfacer"
_REPO_ROOT = Path(__file__).resolve().parent.parent
_TESTS_ROOT = _REPO_ROOT / "tests"

# Frozen ratchet of collector modules; no new language/proxy regex parsers may be added.
_ALLOWED_COLLECTOR_FILES = frozenset(
    {
        "__init__.py",
        "_io.py",
        "baseline.py",
        "cloud.py",
        "code.py",
        "code_builder.py",
        "code_extractors.py",
        "code_go.py",
        "code_java.py",
        "code_ts.py",
        "edr.py",
        "host_posture.py",
        "live/__init__.py",
        "live/_http.py",
        "live/aws_iam.py",
        "live/k8s.py",
        "live/safeline.py",
        "live/wazuh.py",
        "nginx.py",
        "registry.py",
        "standards/__init__.py",
        "standards/cyclonedx.py",
        "standards/gateway_ir.py",
        "standards/iac_ir.py",
        "standards/ocsf.py",
        "standards/sarif.py",
        "waf.py",
    }
)

# Round-named test files are prohibited; the last two grandfathered
# tests/test_round*.py files were dissolved into the module-domain test files.
_GRANDFATHERED_ROUND_TESTS = frozenset()

# Audit-batch test files (test_*_batch*.py) are prohibited for the same reason:
# review patches must land regressions in the module-domain file that owns the
# behaviour instead of stacking horizontal batch suites. The 13 batch/round
# files were dissolved into the module-domain test files.
_GRANDFATHERED_BATCH_TESTS = frozenset()

# Removed source directories that must never be reintroduced.
_FORBIDDEN_SRC_DIRS = frozenset({"legacy", "workers", "web", "lab"})

# Root-level modules of the `wallfacer` package that are importable as
# `wallfacer.<name>` but are not sub-packages of their own.
_ROOT_MODULE_NAMES = frozenset(
    {"paths", "vulns", "observability", "_yaml_fallback"}
)

# Sentinel used for the package root itself (i.e. `src/wallfacer/*.py`).
_ROOT_PKG = "<root>"


def _top_level_import_roots(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    roots: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            roots.add(stmt.module.split(".")[0])
    return roots


def _owning_package(file_path: Path) -> str:
    """Return the package owning *file_path* (`<root>` for top-level modules)."""
    relative = file_path.relative_to(_SRC_ROOT)
    if len(relative.parts) == 1:
        return _ROOT_PKG
    return relative.parts[0]


def _imported_wallfacer_modules(node: ast.stmt) -> list[str]:
    """Return the `wallfacer` sub-module names imported by *node*."""
    modules: list[str] = []
    if isinstance(node, ast.ImportFrom):
        if node.module and node.module.startswith("wallfacer."):
            modules.append(node.module.split(".")[1])
    elif isinstance(node, ast.Import):
        for alias in node.names:
            if alias.name.startswith("wallfacer."):
                modules.append(alias.name.split(".")[1])
    return modules


def _package_edges() -> tuple[frozenset[tuple[str, str]], frozenset[tuple[str, str]]]:
    """Collect package-level import edges of the `wallfacer` source tree.

    Returns `(eager, deferred)` where *eager* edges are module-scope imports and
    *deferred* edges are function-local (or `TYPE_CHECKING`-only) imports used to
    break import cycles at runtime.
    """
    package_names = {
        path.name for path in _SRC_ROOT.iterdir() if path.is_dir() and path.name != "__pycache__"
    }
    known = package_names | _ROOT_MODULE_NAMES

    eager: set[tuple[str, str]] = set()
    deferred: set[tuple[str, str]] = set()

    for file_path in sorted(_SRC_ROOT.rglob("*.py")):
        if "__pycache__" in file_path.relative_to(_SRC_ROOT).parts:
            continue
        owner = _owning_package(file_path)
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))

        for statement in tree.body:
            for imported in _imported_wallfacer_modules(statement):
                if imported in known and imported != owner:
                    eager.add((owner, imported))
            # Nested imports (function bodies, class bodies, try/if blocks) are
            # deferred: they are the mechanism this codebase uses to break cycles.
            for node in ast.walk(statement):
                if node is statement:
                    continue
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    for imported in _imported_wallfacer_modules(node):
                        if imported in known and imported != owner:
                            deferred.add((owner, imported))

    return frozenset(eager), frozenset(deferred)


# The frozen ratchet: every package-to-package import that exists today.
# Adding a dependency means adding it here on purpose, which makes the change
# reviewable. Removing one means removing it here as well.
_ALLOWED_EAGER_EDGES = frozenset(
    {
        ("playbooks", "models"),  # Playbook contracts bind to VulnType/KillChainStage/AuditIntent.
        ("<root>", "guardrails"),
        ("<root>", "models"),
        ("agentcore", "guardrails"),
        ("agentcore", "models"),
        ("cli", "agentcore"),
        ("cli", "closure"),
        ("cli", "collectors"),
        ("cli", "deduction"),
        ("cli", "graph"),
        ("cli", "guardrails"),
        ("cli", "models"),
        ("cli", "observability"),
        ("cli", "playbooks"),  # wallfacer skill list|validate inspects pluggable skills and contracts.
        ("cli", "sandbox"),
        ("cli", "service"),
        ("cli", "workspace"),
        ("closure", "guardrails"),
        ("closure", "models"),
        ("closure", "sandbox"),
        ("closure", "vulns"),
        ("collectors", "_yaml_fallback"),
        ("collectors", "models"),
        ("collectors", "observability"),
        ("collectors", "paths"),
        ("collectors", "vulns"),
        ("deduction", "agentcore"),
        ("deduction", "graph"),
        ("deduction", "guardrails"),
        ("deduction", "models"),
        # paths is a dependency-free leaf module (canonical coordinates and
        # content fingerprints); the code-audit agent needs it to fingerprint
        # the exact file bytes behind a sink.
        ("deduction", "paths"),
        # playbooks is a leaf package (depends only on models); inner deduction
        # agents load machine-checked defensive playbooks on demand.
        ("deduction", "playbooks"),
        ("deduction", "sandbox"),
        ("deduction", "vulns"),
        ("graph", "agentcore"),
        ("graph", "guardrails"),
        ("graph", "models"),
        # paths stays a dependency-free leaf module; config recon uses the
        # asset-identity fingerprint to invalidate stale resume decisions.
        ("graph", "paths"),
        ("guardrails", "models"),
        ("guardrails", "paths"),
        ("sandbox", "collectors"),
        ("sandbox", "graph"),
        ("sandbox", "guardrails"),
        ("sandbox", "models"),
        ("sandbox", "vulns"),
        ("sandbox", "workspace"),
        ("service", "closure"),
        ("service", "deduction"),
        ("service", "graph"),
        ("service", "guardrails"),
        ("service", "models"),
        ("service", "observability"),
        # paths stays a dependency-free leaf module; the pipeline service needs
        # the canonical asset fingerprints to decide what an explicit resume may
        # reuse.
        ("service", "paths"),
        ("service", "sandbox"),
        ("service", "vulns"),
        ("service", "workspace"),
        ("workspace", "_yaml_fallback"),
        ("workspace", "cli"),
        ("workspace", "collectors"),
        ("workspace", "graph"),
        ("workspace", "guardrails"),
        ("workspace", "models"),
        # paths is a dependency-free leaf module; manifest.py reuses
        # semantic_asset_fingerprint for deterministic 4-axis change detection.
        ("workspace", "paths"),
    }
)

_ALLOWED_DEFERRED_EDGES = frozenset(
    {
        ("deduction", "playbooks"),  # cve_verifier emits non-destructive intents via playbooks.
        ("agentcore", "graph"),
        ("agentcore", "models"),
        ("agentcore", "sandbox"),
        ("agentcore", "service"),
        ("cli", "collectors"),
        ("cli", "workspace"),
        ("closure", "graph"),
        ("collectors", "sandbox"),
        ("deduction", "service"),
        ("guardrails", "models"),
        ("sandbox", "observability"),  # AsyncProbeDispatcher binds chain_id log context around sandbox probes.
        ("sandbox", "deduction"),
        ("service", "sandbox"),
        ("workspace", "cli"),
    }
)

# Dependencies that must never exist, in any import style. These encode the
# layering intent of AGENTS.md section 4 and docs/ARCHITECTURE.md:
#
# * `graph` owns persistence and alignment - it must not reach up into the
#   deduction engine, the closure planner, the sandbox, the collectors or the
#   UX layers.
# * `collectors` only normalise artifacts into snapshots - it must not depend
#   on the deduction engine, the closure planner or any UX layer.
# * `agentcore` is the lightweight kernel - it must not depend on the
#   orchestrating `service`/`cli`/`web` layers or on `workspace`.
#   Depending *on* `agentcore` is normal and expected (for redaction).
# * `closure` ranks remediations and must not depend on the deduction engine
#   or on any UX layer.
# * `lab` builds verification environments and must not depend on the
#   deduction engine, the closure planner, the sandbox or any UX layer.
# * `workspace` owns the project lifecycle and must not depend on the
#   deduction engine, the closure planner, the sandbox or any UX layer.
# * `sandbox` executes isolated checks and must not depend on any UX layer.
_FORBIDDEN_EDGES = frozenset(
    {
        ("graph", "deduction"),
        ("graph", "cli"),
        ("graph", "service"),
        ("graph", "collectors"),
        ("graph", "sandbox"),
        ("graph", "closure"),
        ("graph", "workspace"),
        ("collectors", "cli"),
        ("collectors", "service"),
        ("collectors", "deduction"),
        ("collectors", "closure"),
        ("collectors", "graph"),
        ("agentcore", "cli"),
        ("agentcore", "workspace"),
        ("agentcore", "closure"),
        ("agentcore", "collectors"),
        ("closure", "agentcore"),
        ("closure", "cli"),
        ("closure", "service"),
        ("closure", "deduction"),
        ("sandbox", "agentcore"),
        ("service", "agentcore"),
        ("workspace", "agentcore"),
        ("workspace", "deduction"),
        ("workspace", "service"),
        ("workspace", "closure"),
        ("workspace", "sandbox"),
        ("sandbox", "cli"),
        ("sandbox", "service"),
    }
)


_DEFAULT_MAX_SOURCE_LINES = 800

# Stricter ceilings for architectural hotspots that must stay small regardless of
# the generic default (kept here so the LOC ratchet stays single-track).
_TIGHTER_PATH_CEILINGS: dict[str, int] = {
    "cli/mcp/": 700,
    "cli/mcp_server.py": 700,
}

# Incremental file-size ratchet: files exceeding _DEFAULT_MAX_SOURCE_LINES before
# Bottlenecks 3 & 4 are grandfathered at their current ceiling so they can only
# shrink, never grow. None of the Bottleneck 2 split targets may appear here.
_GRANDFATHERED_LINE_CEILINGS: dict[str, int] = {
    "collectors/code_go.py": 1317,
    "closure/planner.py": 1317,
    "cli/commands/run.py": 1204,
    "graph/aligner.py": 1189,
    "deduction/engine.py": 1188,
    "service/pipeline.py": 1181,
    "workspace/runs.py": 1152,
    "graph/neo4j_store.py": 1100,
    "sandbox/live.py": 1061,
    "agentcore/llm.py": 1039,
    "agentcore/harness.py": 1023,
    "collectors/code_java.py": 982,
    "collectors/cloud.py": 934,
    "service/onboarding.py": 926,
    "sandbox/probe_profile.py": 914,
    "workspace/manager.py": 898,
    "sandbox/probe_synthesis.py": 897,
    "deduction/engine_gates.py": 894,
    "sandbox/runtime_cve.py": 859,
    "service/actions/verify_actions.py": 805,
    "collectors/live/wazuh.py": 801,
}


class ArchitectureGuardTests(unittest.TestCase):
    def test_models_is_pure_stdlib_everywhere(self) -> None:
        models_dir = _SRC_ROOT / "models"
        self.assertTrue(models_dir.is_dir(), "src/wallfacer/models/ package must exist.")
        self.assertFalse(
            (_SRC_ROOT / "models.py").exists(),
            "Legacy monolithic src/wallfacer/models.py must stay removed.",
        )
        for models_path in sorted(models_dir.glob("*.py")):
            tree = ast.parse(models_path.read_text(encoding="utf-8"), filename=str(models_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertIn(
                            root,
                            sys.stdlib_module_names,
                            f"Non-stdlib import in {models_path.name}: {root}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.startswith("wallfacer.models."):
                        continue
                    root = node.module.split(".")[0]
                    self.assertIn(
                        root,
                        sys.stdlib_module_names,
                        f"Non-stdlib import in {models_path.name}: {root}",
                    )

    def test_source_file_line_count_ratchet(self) -> None:
        """Keep modules <= 800 lines; grandfathered files may only shrink."""
        actual_lines: dict[str, int] = {}
        for file_path in sorted(_SRC_ROOT.rglob("*.py")):
            rel = file_path.relative_to(_SRC_ROOT)
            if "__pycache__" in rel.parts:
                continue
            rel_posix = rel.as_posix()
            actual_lines[rel_posix] = len(file_path.read_text(encoding="utf-8").splitlines())

        violations: list[str] = []
        for rel_posix, count in actual_lines.items():
            ceiling = _GRANDFATHERED_LINE_CEILINGS.get(rel_posix, _DEFAULT_MAX_SOURCE_LINES)
            for prefix, tighter in _TIGHTER_PATH_CEILINGS.items():
                if rel_posix == prefix or rel_posix.startswith(prefix):
                    ceiling = min(ceiling, tighter)
            if count > ceiling:
                violations.append(f"{rel_posix}: {count} lines > ceiling {ceiling}")
        self.assertEqual(
            violations,
            [],
            f"Source files exceeded line-count ceiling: {violations}",
        )

        stale = sorted(
            rel_posix
            for rel_posix, ceiling in _GRANDFATHERED_LINE_CEILINGS.items()
            if actual_lines.get(rel_posix, 0) <= _DEFAULT_MAX_SOURCE_LINES
            or ceiling <= _DEFAULT_MAX_SOURCE_LINES
        )
        self.assertEqual(
            stale,
            [],
            f"Remove stale entries from _GRANDFATHERED_LINE_CEILINGS: {stale}",
        )

    def test_package_contracts_have_no_third_party_top_level_imports(self) -> None:
        allowed = sys.stdlib_module_names | {"wallfacer"}
        for init_file in sorted(_SRC_ROOT.rglob("__init__.py")):
            roots = _top_level_import_roots(init_file)
            disallowed = roots - allowed
            self.assertEqual(
                disallowed,
                set(),
                f"Third-party top-level imports forbidden in {init_file}: {disallowed}",
            )

    def test_collector_files_match_ratchet(self) -> None:
        """Freeze collector module set so no new language/proxy regex parsers sneak in."""
        collectors_dir = _SRC_ROOT / "collectors"
        actual = {
            p.relative_to(collectors_dir).as_posix()
            for p in collectors_dir.rglob("*.py")
            if "__pycache__" not in p.relative_to(collectors_dir).parts
        }
        unexpected = sorted(actual - _ALLOWED_COLLECTOR_FILES)
        stale = sorted(_ALLOWED_COLLECTOR_FILES - actual)
        self.assertEqual(
            unexpected,
            [],
            f"New collector files are forbidden by the parser-expansion freeze: {unexpected}",
        )
        self.assertEqual(
            stale,
            [],
            f"Remove deleted collector entries from _ALLOWED_COLLECTOR_FILES: {stale}",
        )

    def test_no_new_round_named_tests(self) -> None:
        """Grandfather existing round-named tests; forbid adding new ones."""
        actual = {
            p.relative_to(_REPO_ROOT).as_posix()
            for p in _TESTS_ROOT.rglob("test_round*.py")
            if "__pycache__" not in p.relative_to(_TESTS_ROOT).parts
        }
        unexpected = sorted(actual - _GRANDFATHERED_ROUND_TESTS)
        stale = sorted(_GRANDFATHERED_ROUND_TESTS - actual)
        self.assertEqual(
            unexpected,
            [],
            f"New round-named test files are prohibited: {unexpected}",
        )
        self.assertEqual(
            stale,
            [],
            f"Remove deleted/renamed entries from _GRANDFATHERED_ROUND_TESTS: {stale}",
        )

    def test_no_new_batch_named_tests(self) -> None:
        """Forbid new audit-batch test files; regressions belong in module-domain files."""
        actual = {
            p.relative_to(_TESTS_ROOT).as_posix()
            for p in _TESTS_ROOT.rglob("test_*_batch*.py")
            if "__pycache__" not in p.relative_to(_TESTS_ROOT).parts
        }
        unexpected = sorted(actual - _GRANDFATHERED_BATCH_TESTS)
        stale = sorted(_GRANDFATHERED_BATCH_TESTS - actual)
        self.assertEqual(
            unexpected,
            [],
            f"New audit-batch test files are prohibited: {unexpected}",
        )
        self.assertEqual(
            stale,
            [],
            f"Remove deleted/renamed entries from _GRANDFATHERED_BATCH_TESTS: {stale}",
        )

    def test_removed_packages_stay_deleted(self) -> None:
        """Ensure excised source directories under src/wallfacer/ contain no Python code."""
        present = sorted(
            name
            for name in _FORBIDDEN_SRC_DIRS
            if (_SRC_ROOT / name).exists() and any((_SRC_ROOT / name).rglob("*.py"))
        )
        self.assertEqual(
            present,
            [],
            f"Removed source directories must stay deleted under src/wallfacer/: {present}",
        )

    def test_required_anti_bloat_guard_files_exist(self) -> None:
        required = [
            "scripts/budget_report.py",
            ".githooks/pre-commit",
            ".githooks/pre-push",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/workflows/ci.yml",
        ]
        missing = [rel for rel in required if not (_REPO_ROOT / rel).is_file()]
        self.assertEqual(
            missing,
            [],
            f"Missing required anti-bloat guard files: {missing}",
        )

    def test_mcp_canonical_tool_surface(self) -> None:
        """Freeze advertised MCP surface to the exact 10 orthogonal primitives."""
        from wallfacer.cli.mcp_server import TOOL_DEFINITIONS

        expected = {
            "wallfacer_workspace",
            "wallfacer_orient",
            "wallfacer_graph_query",
            "wallfacer_verify_anchor",
            "wallfacer_graph_write",
            "wallfacer_run_pipeline",
            "wallfacer_plan_choke_points",
            "wallfacer_sandbox_http",
            "wallfacer_sandbox_probe",
            "wallfacer_closure",
        }
        actual = [str(t["name"]) for t in TOOL_DEFINITIONS]
        self.assertEqual(len(actual), 10, f"Expected 10 canonical MCP tools, got {len(actual)}: {actual}")
        self.assertEqual(set(actual), expected)


class PackageDependencyLayeringTests(unittest.TestCase):
    """Freeze the package-layer dependency directions described in the docs."""

    def test_eager_package_dependencies_match_the_ratchet(self) -> None:
        eager, _ = _package_edges()
        unexpected = eager - _ALLOWED_EAGER_EDGES
        self.assertEqual(
            unexpected,
            set(),
            "New module-scope package dependencies are not in the allowlist. "
            "If the dependency is architecturally sound, add it to "
            "_ALLOWED_EAGER_EDGES with a rationale; otherwise invert the dependency.",
        )

    def test_deferred_package_dependencies_match_the_ratchet(self) -> None:
        _, deferred = _package_edges()
        unexpected = deferred - _ALLOWED_DEFERRED_EDGES
        self.assertEqual(
            unexpected,
            set(),
            "New deferred (function-local) package dependencies are not in the allowlist. "
            "Deferred imports are the sanctioned cycle-breaking mechanism, so each new "
            "one must be recorded in _ALLOWED_DEFERRED_EDGES on purpose.",
        )

    def test_forbidden_package_dependencies_are_absent(self) -> None:
        eager, deferred = _package_edges()
        observed = eager | deferred
        violations = observed & _FORBIDDEN_EDGES
        self.assertEqual(
            violations,
            set(),
            "Forbidden package dependencies detected. These invert the layering "
            "documented in AGENTS.md section 4 and docs/ARCHITECTURE.md.",
        )

    def test_ratchet_has_no_stale_entries(self) -> None:
        """Every allowlisted edge must still exist, so the ratchet stays truthful."""
        eager, deferred = _package_edges()
        stale = (_ALLOWED_EAGER_EDGES - eager) | (_ALLOWED_DEFERRED_EDGES - deferred)
        self.assertEqual(
            stale,
            set(),
            "The dependency allowlist lists edges that no longer exist. "
            "Remove them so the ratchet reflects the real dependency graph.",
        )

    def test_collectors_use_shared_io_primitive(self) -> None:
        """All collector modules except _io.py must route traversal and reads through _io.py."""
        collectors_dir = _SRC_ROOT / "collectors"
        offenders: list[str] = []
        for file_path in sorted(collectors_dir.rglob("*.py")):
            rel = file_path.relative_to(collectors_dir)
            if "__pycache__" in rel.parts or rel.as_posix() == "_io.py":
                continue
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"rglob", "read_text"}
                ):
                    offenders.append(f"{rel.as_posix()}:{node.lineno}: .{node.func.attr}()")
        self.assertEqual(
            offenders,
            [],
            f"Collectors must use wallfacer.collectors._io instead of direct rglob/read_text: {offenders}",
        )

    def test_legacy_package_does_not_exist(self) -> None:
        """wallfacer.legacy has been deleted and must not be imported anywhere."""
        self.assertFalse(
            (_SRC_ROOT / "legacy").exists(),
            "src/wallfacer/legacy/ must remain deleted.",
        )
        importers: list[str] = []
        for file_path in sorted(_SRC_ROOT.rglob("*.py")):
            rel = file_path.relative_to(_SRC_ROOT)
            if "__pycache__" in rel.parts:
                continue
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    if "legacy" in _imported_wallfacer_modules(node):
                        importers.append(str(rel))
        self.assertEqual(
            importers,
            [],
            f"No source module may import wallfacer.legacy: {sorted(set(importers))}",
        )

    def test_guardrails_dependency_purity(self) -> None:
        """Layer-1 guardrails/ may depend only on stdlib, models, paths, and itself."""
        guardrails_dir = _SRC_ROOT / "guardrails"
        self.assertTrue(guardrails_dir.is_dir(), "src/wallfacer/guardrails/ package must exist.")
        allowed_roots = sys.stdlib_module_names | {"wallfacer"}
        allowed_wallfacer = {"guardrails", "models", "paths"}
        violations: list[str] = []
        for file_path in sorted(guardrails_dir.rglob("*.py")):
            rel = file_path.relative_to(_SRC_ROOT).as_posix()
            if "__pycache__" in rel:
                continue
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        if root not in allowed_roots:
                            violations.append(f"{rel}:{node.lineno}: {alias.name}")
                        elif alias.name.startswith("wallfacer."):
                            sub = alias.name.split(".")[1]
                            if sub not in allowed_wallfacer:
                                violations.append(f"{rel}:{node.lineno}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    if root not in allowed_roots:
                        violations.append(f"{rel}:{node.lineno}: {node.module}")
                    elif node.module.startswith("wallfacer."):
                        sub = node.module.split(".")[1]
                        if sub not in allowed_wallfacer:
                            violations.append(f"{rel}:{node.lineno}: {node.module}")
        self.assertEqual(
            violations,
            [],
            f"guardrails/ must depend only on stdlib, models, paths, and guardrails: {violations}",
        )

    def test_mcp_never_imports_agentcore(self) -> None:
        """cli/mcp/ is a thin protocol shell and must never import wallfacer.agentcore."""
        mcp_dir = _SRC_ROOT / "cli" / "mcp"
        offenders: list[str] = []
        for file_path in sorted(mcp_dir.rglob("*.py")):
            rel = file_path.relative_to(_SRC_ROOT).as_posix()
            if "__pycache__" in rel:
                continue
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    if "agentcore" in _imported_wallfacer_modules(node):
                        offenders.append(f"{rel}:{node.lineno}")
        self.assertEqual(
            offenders,
            [],
            f"cli/mcp/ must never import wallfacer.agentcore: {offenders}",
        )

    def test_graph_core_never_imports_agentcore(self) -> None:
        """Only the two LLM agent modules inside graph/ may import wallfacer.agentcore."""
        allowed = {"graph/config_recon.py", "graph/llm_aligner.py"}
        graph_dir = _SRC_ROOT / "graph"
        offenders: list[str] = []
        for file_path in sorted(graph_dir.rglob("*.py")):
            rel = file_path.relative_to(_SRC_ROOT).as_posix()
            if "__pycache__" in rel or rel in allowed:
                continue
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    if "agentcore" in _imported_wallfacer_modules(node):
                        offenders.append(f"{rel}:{node.lineno}")
        self.assertEqual(
            offenders,
            [],
            f"graph/ core modules must not import wallfacer.agentcore: {offenders}",
        )

    def test_mcp_thin_shell_no_direct_graph_or_persistence_logic(self) -> None:
        """cli/mcp/ must route graph mutations and snapshot persistence through service/actions/."""
        mcp_dir = _SRC_ROOT / "cli" / "mcp"
        forbidden_calls = {"SecurityNode", "SecurityEdge", "save_graph_snapshot"}
        offenders: list[str] = []
        for file_path in sorted(mcp_dir.rglob("*.py")):
            rel = file_path.relative_to(_SRC_ROOT).as_posix()
            if "__pycache__" in rel:
                continue
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = (
                        node.func.id
                        if isinstance(node.func, ast.Name)
                        else node.func.attr
                        if isinstance(node.func, ast.Attribute)
                        else ""
                    )
                    if func_name in forbidden_calls:
                        offenders.append(f"{rel}:{node.lineno}: {func_name}()")
        self.assertEqual(
            offenders,
            [],
            f"cli/mcp/ must delegate graph construction/persistence to service/actions/: {offenders}",
        )


if __name__ == "__main__":
    unittest.main()
