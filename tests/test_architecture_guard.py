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
        ("<root>", "agentcore"),
        ("<root>", "models"),
        ("agentcore", "models"),
        ("agentcore", "paths"),
        ("agentcore", "vulns"),
        ("cli", "agentcore"),
        ("cli", "closure"),
        ("cli", "collectors"),
        ("cli", "deduction"),
        ("cli", "graph"),
        ("cli", "models"),
        ("cli", "observability"),
        ("cli", "sandbox"),
        ("cli", "service"),
        ("cli", "web"),
        ("cli", "workspace"),
        ("closure", "agentcore"),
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
        ("graph", "models"),
        # paths stays a dependency-free leaf module; config recon uses the
        # asset-identity fingerprint to invalidate stale resume decisions.
        ("graph", "paths"),
        ("lab", "_yaml_fallback"),
        ("lab", "agentcore"),  # lab/twin/ wraps redaction and verdict evidence guards.
        ("lab", "collectors"),
        ("lab", "graph"),  # lab/twin/waf_shim.py reads WAF rules from GraphStore.
        ("lab", "models"),
        ("lab", "sandbox"),  # lab/twin/ replays LiveHttpSandbox & EdrObserver against its local twin.
        ("sandbox", "agentcore"),
        ("sandbox", "collectors"),
        ("sandbox", "graph"),
        ("sandbox", "models"),
        ("sandbox", "vulns"),
        ("sandbox", "workspace"),
        ("service", "agentcore"),
        ("service", "closure"),
        ("service", "deduction"),
        ("service", "graph"),
        ("service", "models"),
        ("service", "observability"),
        # paths stays a dependency-free leaf module; the pipeline service needs
        # the canonical asset fingerprints to decide what an explicit resume may
        # reuse.
        ("service", "paths"),
        ("service", "sandbox"),
        ("service", "workspace"),
        ("web", "agentcore"),
        ("web", "cli"),
        ("web", "closure"),
        ("web", "collectors"),
        ("web", "deduction"),
        ("web", "graph"),
        ("web", "models"),
        ("web", "observability"),
        ("web", "sandbox"),
        ("web", "service"),
        ("web", "workspace"),
        # workers is the read-only external-scanner boundary: it reuses
        # agentcore (redaction & confinement), collectors (schema normalization),
        # models (AuditIntent/WorkerReceipt/graph entities), and observability.
        ("workers", "agentcore"),
        ("workers", "collectors"),
        ("workers", "models"),
        ("workers", "observability"),
        ("workspace", "_yaml_fallback"),
        ("workspace", "agentcore"),
        ("workspace", "cli"),
        ("workspace", "collectors"),
        ("workspace", "graph"),
        ("workspace", "models"),
    }
)

_ALLOWED_DEFERRED_EDGES = frozenset(
    {
        ("deduction", "playbooks"),  # cve_verifier emits non-destructive intents via playbooks.
        ("agentcore", "graph"),
        ("agentcore", "models"),
        ("agentcore", "sandbox"),
        ("cli", "collectors"),
        ("cli", "lab"),
        ("cli", "workspace"),
        ("closure", "graph"),
        ("collectors", "sandbox"),
        ("lab", "collectors"),
        ("sandbox", "observability"),  # AsyncProbeDispatcher binds chain_id log context around sandbox probes.
        ("sandbox", "deduction"),
        ("sandbox", "lab"),  # Single lazy factory dispatch for kind == "twin" in sandbox/factory.py.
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
        ("graph", "web"),
        ("graph", "service"),
        ("graph", "collectors"),
        ("graph", "sandbox"),
        ("graph", "closure"),
        ("graph", "lab"),
        ("graph", "workspace"),
        ("collectors", "cli"),
        ("collectors", "web"),
        ("collectors", "service"),
        ("collectors", "deduction"),
        ("collectors", "closure"),
        ("collectors", "lab"),
        ("collectors", "graph"),
        ("agentcore", "cli"),
        ("agentcore", "web"),
        ("agentcore", "service"),
        ("agentcore", "workspace"),
        ("agentcore", "closure"),
        ("agentcore", "lab"),
        ("agentcore", "collectors"),
        ("closure", "cli"),
        ("closure", "web"),
        ("closure", "service"),
        ("closure", "deduction"),
        ("closure", "lab"),
        ("lab", "cli"),
        ("lab", "web"),
        ("lab", "service"),
        ("lab", "deduction"),
        ("lab", "closure"),
        ("workspace", "deduction"),
        ("workspace", "service"),
        ("workspace", "closure"),
        ("workspace", "sandbox"),
        ("workspace", "web"),
        ("workspace", "lab"),
        ("sandbox", "cli"),
        ("sandbox", "web"),
        ("sandbox", "service"),
        ("workers", "cli"),
        ("workers", "web"),
        ("workers", "service"),
        ("workers", "deduction"),
        ("workers", "closure"),
        ("workers", "lab"),
        ("workers", "sandbox"),
        ("workers", "workspace"),
    }
)


_DEFAULT_MAX_SOURCE_LINES = 800

# Incremental file-size ratchet: files exceeding _DEFAULT_MAX_SOURCE_LINES before
# Bottlenecks 3 & 4 are grandfathered at their current ceiling so they can only
# shrink, never grow. None of the Bottleneck 2 split targets may appear here.
_GRANDFATHERED_LINE_CEILINGS: dict[str, int] = {
    "deduction/code_audit.py": 1335,
    "collectors/code_go.py": 1317,
    "closure/planner.py": 1317,
    "cli/commands/run.py": 1204,
    "graph/aligner.py": 1189,
    "deduction/engine.py": 1188,
    "service/pipeline.py": 1181,
    "workspace/runs.py": 1152,
    "graph/neo4j_store.py": 1095,
    "sandbox/live.py": 1061,
    "agentcore/llm.py": 1039,
    "graph/config_recon.py": 1033,
    "agentcore/harness.py": 1023,
    "collectors/code_java.py": 982,
    "lab/builder.py": 963,
    "agentcore/graph_tools.py": 940,
    "collectors/cloud.py": 934,
    "service/onboarding.py": 926,
    "sandbox/probe_profile.py": 914,
    "agentcore/confinement.py": 911,
    "workspace/manager.py": 898,
    "sandbox/probe_synthesis.py": 897,
    "deduction/engine_gates.py": 894,
    "lab/render.py": 866,
    "sandbox/runtime_cve.py": 859,
    "collectors/code.py": 847,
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


if __name__ == "__main__":
    unittest.main()
