"""Rewrite relative Markdown links from an English document into its Chinese mirror.

The bilingual documentation policy keeps ``docs/zh/`` as a 1:1 mirror of the English
set. Relative links inside a mirrored document must be rewritten so that:

* links to other **mirrored documents** point at their Chinese counterpart, and
* links to code, assets, or non-mirrored files point at the real path.

Usage:
    python3 scripts/mirror_links.py --check   # report mismatches
    python3 scripts/mirror_links.py --apply   # rewrite the mirrors in place
"""

from __future__ import annotations

import argparse
import os
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CHINESE_DIR = "docs/zh"

# Documents that are deliberately not mirrored into the Chinese set.
UNMIRRORED = frozenset(
    {
        "AGENTS.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "skills/wallfacer/SKILL.md",
    }
)

# The canonical English documentation set.
ENGLISH_DOCUMENTS = (
    "README.md",
    "AGENTS.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "docs/ARCHITECTURE.md",
    "docs/BENCHMARK.md",
    "docs/E2E_LIVE_LLM_VALIDATION.md",
    "docs/GOGS_LAB_REPORT.md",
    "docs/INPUT_SPEC.md",
    "docs/ITERATION_PLAN.md",
    "docs/JAVA_LAB_REPORT.md",
    "docs/LAB_ENV_REPRODUCTION.md",
    "docs/PRD.md",
    "docs/RETROSPECTIVE.md",
    "docs/SANDBOX_PLAN.md",
    "docs/SEARXNG_LAB_REPORT.md",
    "docs/TABLETOP_SIMULATION.md",
    "docs/TECHDEBT.md",
    "dev/README.md",
    "examples/gogs-lab/README.md",
    "examples/java-lab/README.md",
    "examples/juice-shop-lab/README.md",
    "examples/searxng-lab/README.md",
    "skills/wallfacer/SKILL.md",
)

_LINK_RE = re.compile(r"(\[[^\]]*\]\()([^)\s]+)(\))")
_REF_RE = re.compile(r"^(\s*\[[^\]]+\]:[ \t]*)([^\s]+)", re.MULTILINE)


def mirror_path(relative: str) -> str:
    """Return the Chinese mirror path for the English document *relative*.

    The mirror flattens the "docs/" segment, so "docs/ARCHITECTURE.md" becomes
    "docs/zh/ARCHITECTURE.md" while "dev/README.md" becomes "docs/zh/dev/README.md".
    """
    if relative.startswith("docs/"):
        relative = relative[len("docs/") :]
    return str(Path(CHINESE_DIR) / relative)


def build_mirror_map() -> dict[str, str]:
    """Return the mapping of English document paths to their Chinese mirror paths."""
    mapping: dict[str, str] = {}
    for relative in ENGLISH_DOCUMENTS:
        if relative in UNMIRRORED:
            continue
        mapping[relative] = mirror_path(relative)
    return mapping


def rewrite_target(target: str, mirror: Path, mirror_map: dict[str, str]) -> str:
    """Return *target* rewritten so that it resolves correctly from the mirror document."""
    if target.startswith(("http://", "https://", "mailto:", "#")):
        return target
    path_part, _, fragment = target.partition("#")
    if not path_part:
        return target
    if path_part.startswith("/"):
        resolved = (REPO_ROOT / path_part.lstrip("/")).resolve()
    else:
        resolved = (mirror.parent / path_part).resolve()
    try:
        relative_to_repo = resolved.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return target
    destination = mirror_map.get(relative_to_repo, relative_to_repo)
    new_path = Path(os.path.relpath(REPO_ROOT / destination, mirror.parent)).as_posix()
    if fragment:
        return f"{new_path}#{fragment}"
    return new_path


def rewrite_document(text: str, mirror: Path, mirror_map: dict[str, str]) -> str:
    """Rewrite every relative link in *text* for the mirror document at *mirror*."""

    def link_sub(match: re.Match[str]) -> str:
        return match.group(1) + rewrite_target(match.group(2), mirror, mirror_map) + match.group(3)

    def ref_sub(match: re.Match[str]) -> str:
        return match.group(1) + rewrite_target(match.group(2), mirror, mirror_map)

    return _REF_RE.sub(ref_sub, _LINK_RE.sub(link_sub, text))


def main(argv: list[str] | None = None) -> int:
    """Rewrite the Chinese mirrors so their relative links resolve from docs/zh/."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Rewrite the mirror files in place.")
    parser.add_argument("--check", action="store_true", help="Only report files that need a rewrite.")
    args = parser.parse_args(argv)

    mirror_map = build_mirror_map()
    changed: list[str] = []
    for english_relative, chinese_relative in sorted(mirror_map.items()):
        source = REPO_ROOT / english_relative
        mirror = REPO_ROOT / chinese_relative
        if not source.is_file() or not mirror.is_file():
            continue
        original = mirror.read_text(encoding="utf-8")
        rewritten = rewrite_document(original, mirror, mirror_map)
        if rewritten != original:
            changed.append(chinese_relative)
            if args.apply:
                mirror.write_text(rewritten, encoding="utf-8")

    for relative in changed:
        print(f"{relative}")
    print(f"{len(changed)} mirror file(s) need a link rewrite.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
