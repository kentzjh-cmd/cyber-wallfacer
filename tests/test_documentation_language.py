"""Documentation language and link-integrity guard tests.

The project maintains its documentation set in **English**. These tests make that
invariant mechanical instead of reviewer discipline:

1. Every canonical (English-primary) document contains no CJK characters.
2. The frozen Chinese archive under "docs/zh/" does contain CJK characters, so the
   archive cannot be silently emptied.
3. Every relative link in the documentation set resolves to an existing file.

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
    "SECURITY.md",
    "CHANGELOG.md",
    "docs/ARCHITECTURE.md",
    "docs/BENCHMARK.md",
    "docs/E2E_LIVE_LLM_VALIDATION.md",
    "docs/INPUT_SPEC.md",
    "docs/ITERATION_PLAN.md",
    "docs/LAB_ENV_REPRODUCTION.md",
    "docs/PRD.md",
    "docs/RETROSPECTIVE.md",
    "docs/SANDBOX_PLAN.md",
    "docs/SEARXNG_LAB_REPORT.md",
    "docs/TABLETOP_SIMULATION.md",
    "docs/TASKS.md",
    "dev/README.md",
    "examples/juice-shop-lab/README.md",
    "examples/searxng-lab/README.md",
    "skills/wallfacer/SKILL.md",
)

# The frozen Chinese archive. It mirrors the English document set one level down.
_CHINESE_ARCHIVE_DIR = "docs/zh"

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
    r"(" + _TICK * 3 + r".*?" + _TICK * 3 + r"|~~~.*?~~~)",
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

    def test_chinese_archive_is_populated(self) -> None:
        archive = _REPO_ROOT / _CHINESE_ARCHIVE_DIR
        self.assertTrue(archive.is_dir(), f"Missing Chinese archive: {_CHINESE_ARCHIVE_DIR}")
        archive_files = sorted(path for path in archive.rglob("*.md"))
        self.assertTrue(
            archive_files,
            f"The Chinese archive {_CHINESE_ARCHIVE_DIR}/ must keep the original "
            "Chinese documents as a frozen archive.",
        )
        for path in archive_files:
            with self.subTest(document=str(path.relative_to(_REPO_ROOT))):
                text = path.read_text(encoding="utf-8")
                self.assertTrue(
                    _CJK_RUN_RE.search(text),
                    f"{path.relative_to(_REPO_ROOT)} is in the Chinese archive but "
                    "contains no CJK characters; the archive must preserve the "
                    "original Chinese text.",
                )

    def test_chinese_archive_mirrors_the_english_set(self) -> None:
        expected = {
            "docs/zh/INDEX.md",
            "docs/zh/README.md",
            "docs/zh/ARCHITECTURE.md",
            "docs/zh/PRD.md",
            "docs/zh/TASKS.md",
            "docs/zh/ITERATION_PLAN.md",
            "docs/zh/INPUT_SPEC.md",
            "docs/zh/SANDBOX_PLAN.md",
            "docs/zh/RETROSPECTIVE.md",
            "docs/zh/LAB_ENV_REPRODUCTION.md",
            "docs/zh/SEARXNG_LAB_REPORT.md",
            "docs/zh/TABLETOP_SIMULATION.md",
            "docs/zh/dev/README.md",
            "docs/zh/examples/juice-shop-lab/README.md",
            "docs/zh/examples/searxng-lab/README.md",
        }
        actual = {
            str(path.relative_to(_REPO_ROOT))
            for path in (_REPO_ROOT / _CHINESE_ARCHIVE_DIR).rglob("*.md")
        }
        self.assertEqual(
            actual,
            expected,
            "The Chinese archive must mirror the English document set exactly.",
        )


class DocumentationLinkTests(unittest.TestCase):
    def test_relative_links_resolve(self) -> None:
        documents = [_REPO_ROOT / relative for relative in _ENGLISH_DOCUMENTS]
        documents += sorted((_REPO_ROOT / _CHINESE_ARCHIVE_DIR).rglob("*.md"))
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
