"""Documentation language, mirror, and link-integrity guard tests.

The project maintains its documentation set in **English**, and maintains a
**parallel Chinese mirror** of that set under "docs/zh/". These tests make the
invariants mechanical instead of reviewer discipline:

1. Every canonical (English) document contains no untranslated CJK text.
2. Every canonical document that is meant to be mirrored has a Chinese
   counterpart under "docs/zh/", and every file in "docs/zh/" is either such a
   counterpart or the archive index.
3. Every Chinese mirror actually contains Chinese text, so a mirror cannot be
   silently emptied or replaced with a copy of the English.
4. Every relative link in the documentation set (either language) resolves.

A small set of proper nouns is allowed to keep their Chinese form, because they
are the project's own name and cannot be translated without losing meaning.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent

# The canonical, maintained (English) documentation set.
_ENGLISH_DOCUMENTS = (
    "README.md",
    "AGENTS.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "docs/AGY_RANGE_E2E_REPORT.md",
    "docs/ARCHITECTURE.md",
    "docs/BENCHMARK.md",
    "docs/DELIVERED_MILESTONES.md",
    "docs/E2E_LIVE_LLM_VALIDATION.md",
    "docs/GOGS_LAB_REPORT.md",
    "docs/BLIND_LAB_REPORT.md",
    "docs/DOLIBARR_LAB_REPORT.md",
    "docs/FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md",
    "docs/INPUT_SPEC.md",
    "docs/ITERATION_PLAN.md",
    "docs/JAVA_LAB_REPORT.md",
    "docs/LAB_ENV_REPRODUCTION.md",
    "docs/MEMOS_CLOUD_PILOT_REPORT.md",
    "docs/N7_LIVEFIRE_REPORT.md",
    "docs/PRD.md",
    "docs/RED_VS_BLUE_BENCHMARK.md",
    "docs/RETROSPECTIVE.md",
    "docs/SANDBOX_PLAN.md",
    "docs/SEARXNG_LAB_REPORT.md",
    "docs/TASKS.md",
    "docs/TABLETOP_SIMULATION.md",
    "docs/TENCENT_RANGE_REGRESSION_REPORT.md",
    "docs/TECHDEBT.md",
    "dev/README.md",
    "examples/java-lab/README.md",
    "examples/juice-shop-lab/README.md",
    "skills/wallfacer/SKILL.md",
)

# The Chinese mirror directory. It mirrors the English set one level down.
_CHINESE_MIRROR_DIR = "docs/zh"

# Canonical documents that are intentionally NOT mirrored into the Chinese set:
# the project-governance files stay English-only, and the agent skill is read
# by external Coding Agents that expect the English playbook.
_UNMIRRORED_ENGLISH = frozenset(
    {
        "AGENTS.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "skills/wallfacer/SKILL.md",
    }
)

# The archive index is the only file in the mirror directory that has no English
# counterpart of its own.
_MIRROR_INDEX = "docs/zh/INDEX.md"

# Proper nouns that legitimately keep their Chinese form: the project's own name
# and the Chinese product names of the third-party controls it integrates.
_ALLOWED_CJK_TERMS = frozenset(
    {
        "\u9762\u58c1\u8005",  # Wallfacer
        "\u7834\u58c1\u4eba",  # Wallbreaker
        "\u96f7\u6c60",  # SafeLine
    }
)

_CJK_RUN_RE = re.compile(
    r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U0002ffff]+"
)
_LINK_TARGET_RE = re.compile(r"\]\(([^)\s]+)\)")
_REF_DEF_RE = re.compile(r"^\s*\[[^\]]+\]:[ \t]*(\S+)", re.MULTILINE)

_TICK = chr(96)
_FENCE_RE = re.compile(
    "(" + _TICK * 3 + ".*?" + _TICK * 3 + "|~~~.*?~~~)",
    re.DOTALL,
)


def _cjk_terms(text: str) -> list[str]:
    """Return the CJK runs in *text* that are not allowed proper nouns."""
    scrubbed = text
    for term in _ALLOWED_CJK_TERMS:
        scrubbed = scrubbed.replace(term, "")
    return _CJK_RUN_RE.findall(scrubbed)


def _strip_code_fences(text: str) -> str:
    """Remove fenced code blocks so their contents are not scanned for links."""
    return "".join(
        part for index, part in enumerate(_FENCE_RE.split(text)) if index % 2 == 0
    )


def _local_link_targets(text: str) -> list[str]:
    """Return the local (non-URL) link targets declared in *text*."""
    stripped = _strip_code_fences(text)
    targets = [match.group(1) for match in _LINK_TARGET_RE.finditer(stripped)]
    targets += [match.group(1) for match in _REF_DEF_RE.finditer(stripped)]
    return [target for target in targets if not target.startswith(("http", "mailto:", "#"))]


def _mirror_path(relative: str) -> str:
    """Return the Chinese mirror path for the English document *relative*.

    The mirror flattens the "docs/" segment, so "docs/ARCHITECTURE.md" becomes
    "docs/zh/ARCHITECTURE.md" while "dev/README.md" becomes "docs/zh/dev/README.md".
    """
    if relative.startswith("docs/"):
        relative = relative[len("docs/") :]
    return str(Path(_CHINESE_MIRROR_DIR) / relative)


def _expected_mirror_paths() -> set[str]:
    """Return the Chinese mirror paths that must exist, derived from the English set."""
    return {
        _mirror_path(relative)
        for relative in _ENGLISH_DOCUMENTS
        if relative not in _UNMIRRORED_ENGLISH
    }


class DocumentationLanguageTests(unittest.TestCase):
    def test_english_documents_exist(self) -> None:
        for relative in _ENGLISH_DOCUMENTS:
            with self.subTest(document=relative):
                self.assertTrue(
                    (_REPO_ROOT / relative).is_file(),
                    f"Missing English document: {relative}",
                )

    def test_english_documents_contain_no_cjk(self) -> None:
        for relative in _ENGLISH_DOCUMENTS:
            path = _REPO_ROOT / relative
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            with self.subTest(document=relative):
                offenders = _cjk_terms(text)
                self.assertEqual(
                    offenders,
                    [],
                    f"{relative} contains untranslated CJK text: {offenders[:10]}. "
                    "English is the primary language of the documentation set; "
                    "translate the prose or move the document to docs/zh/.",
                )

    def test_chinese_mirror_is_populated(self) -> None:
        mirror = _REPO_ROOT / _CHINESE_MIRROR_DIR
        self.assertTrue(mirror.is_dir(), f"Missing Chinese mirror: {_CHINESE_MIRROR_DIR}")
        archive_files = sorted(path for path in mirror.rglob("*.md"))
        self.assertTrue(
            archive_files,
            f"The Chinese mirror {_CHINESE_MIRROR_DIR}/ must keep the translated documents.",
        )
        for path in archive_files:
            with self.subTest(document=str(path.relative_to(_REPO_ROOT))):
                text = path.read_text(encoding="utf-8")
                self.assertTrue(
                    _CJK_RUN_RE.search(text),
                    f"{path.relative_to(_REPO_ROOT)} is in the Chinese mirror but "
                    "contains no CJK characters; every mirrored document must "
                    "actually be translated.",
                )

    def test_chinese_mirror_covers_the_english_set(self) -> None:
        expected = _expected_mirror_paths() | {_MIRROR_INDEX}
        actual = {
            str(path.relative_to(_REPO_ROOT))
            for path in (_REPO_ROOT / _CHINESE_MIRROR_DIR).rglob("*.md")
        }
        self.assertEqual(
            actual,
            expected,
            "The Chinese mirror must cover the English document set exactly. "
            "Missing: " + ", ".join(sorted(expected - actual)) + "; "
            "unexpected: " + ", ".join(sorted(actual - expected)),
        )

    def test_every_mirror_has_an_english_counterpart(self) -> None:
        for relative in sorted(_expected_mirror_paths()):
            with self.subTest(mirror=relative):
                mirrored = relative[len(_CHINESE_MIRROR_DIR) + 1 :]
                english = f"docs/{mirrored}" if mirrored.count("/") == 0 else mirrored
                english = next(
                    (
                        candidate
                        for candidate in _ENGLISH_DOCUMENTS
                        if _mirror_path(candidate) == relative
                    ),
                    "",
                )
                self.assertTrue(
                    english and (_REPO_ROOT / english).is_file(),
                    f"Mirror {relative} has no English source document.",
                )


class DocumentationLinkTests(unittest.TestCase):
    def test_relative_links_resolve(self) -> None:
        documents = [_REPO_ROOT / relative for relative in _ENGLISH_DOCUMENTS]
        documents += sorted((_REPO_ROOT / _CHINESE_MIRROR_DIR).rglob("*.md"))
        for path in documents:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for target in _local_link_targets(text):
                base = target.split("#")[0]
                if not base:
                    continue
                if base.startswith("/"):
                    candidate = _REPO_ROOT / base.lstrip("/")
                else:
                    candidate = path.parent / base
                with self.subTest(document=str(path.relative_to(_REPO_ROOT)), link=target):
                    self.assertTrue(
                        candidate.resolve().exists(),
                        f"Broken link {target!r} in {path.relative_to(_REPO_ROOT)}",
                    )


if __name__ == "__main__":
    unittest.main()
