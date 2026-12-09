from __future__ import annotations

import re
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent

_MILESTONE_ROW_RE = re.compile(
    r"^\| \*\*(?P<id>M[0-9]+(?:-[A-Z])?(?:/[A-Z])?)\b"
)
# A milestone-overview row ("M5 Real Production Project Lab Closure") is distinguished
# from a task row ("M5-1 ...") by the absence of a task-id suffix.
_MILESTONE_OVERVIEW_RE = re.compile(
    r"^\| \*\*(?P<id>M[0-9]+(?:-[AB])?(?:/[A-Z])?)\b(?P<title>[^*]*)\*\*\s*\|\s*Sprint\b"
)
_TABLE_ROW_RE = re.compile(r"^\|\s"
)
_CODE_FENCE_RE = re.compile(
    r"(" + chr(96) * 3 + r".*?" + chr(96) * 3 + r"|~~~.*?~~~)",
    re.DOTALL,
)
# A measured hotspot row of the technical-debt register is a four-cell table row
# whose last two cells are the measured complexity and line count:
# "| `sandbox/probe_synthesis.py:440` | `synthesize_live_probe` | 103 | 290 |"
# The row is parsed by cell splitting (see _hotspot_rows) so that the mirrored
# Chinese table, whose header cells are translated, yields the same tuples.
_BASELINE_COMMIT_RE = re.compile(r"@ " + chr(96) + r"(?P<sha>[0-9a-f]{7,40})" + chr(96))
_VERSION_RE = re.compile(r"v(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)")


def _strip_fences(text: str) -> str:
    """Return *text* with fenced code blocks removed."""
    return "".join(
        part for index, part in enumerate(_CODE_FENCE_RE.split(text)) if index % 2 == 0
    )


def _header_block(text: str) -> str:
    """Return the leading blockquote header of *text* (the baseline declaration)."""
    header: list[str] = []
    for line in _strip_fences(text).splitlines():
        if line.startswith(">"):
            header.append(line)
        elif header:
            break
    return "\n".join(header)


def _milestone_ids(text: str) -> list[str]:
    """Return every milestone/task identifier declared in the table rows of *text*."""
    ids: list[str] = []
    for line in _strip_fences(text).splitlines():
        match = _MILESTONE_ROW_RE.match(line)
        if match:
            ids.append(match.group("id"))
    return ids


def _milestone_overview_ids(text: str) -> list[str]:
    """Return the milestone-overview identifiers ("M5", "M6", ...) of *text*."""
    ids: list[str] = []
    for line in _strip_fences(text).splitlines():
        match = _MILESTONE_OVERVIEW_RE.match(line)
        if match:
            ids.append(match.group("id"))
    return ids


def _milestone_release_versions(text: str) -> dict[str, str]:
    """Map each milestone-overview identifier to the release version declared for it."""
    versions: dict[str, str] = {}
    for line in _strip_fences(text).splitlines():
        match = _MILESTONE_OVERVIEW_RE.match(line)
        if not match:
            continue
        columns = [column.strip() for column in line.strip().strip("|").split("|")]
        identifier = match.group("id")
        version = next(
            (column for column in columns if re.fullmatch(chr(96) + r"v\d+\.\d+\.\d+" + chr(96), column)),
            "",
        )
        if identifier in versions:
            # A duplicated milestone row is reported by the uniqueness test; keep the
            # first occurrence here so the two assertions stay independent.
            continue
        versions[identifier] = version.strip(chr(96))
    return versions


def _hotspot_rows(text: str) -> list[tuple[str, str, int, int]]:
    """Return the measured hotspot rows of a technical-debt register.

    A hotspot row is a four-cell table row whose last two cells hold the measured
    cyclomatic complexity and the line count. Parsing by cell splitting keeps the
    English table and its mirrored Chinese table comparable even though their
    header cells are translated.
    """
    rows: list[tuple[str, str, int, int]] = []
    for line in _strip_fences(text).splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip(chr(96)) for cell in line.strip().strip("|").split("|")]
        if len(cells) != 4:
            continue
        location, function, complexity, lines = cells
        if not location or not function:
            continue
        if not (complexity.isdigit() and lines.isdigit()):
            continue
        rows.append((location, function, int(complexity), int(lines)))
    return rows


def _baseline_commit(text: str) -> str:
    """Return the baseline commit named in the header of *text*, or an empty string."""
    match = _BASELINE_COMMIT_RE.search(_header_block(text))
    return match.group("sha") if match else ""


def _baseline_version(text: str) -> str:
    """Return the release version named in the header of *text*, or an empty string.

    The version is looked up *after* the baseline marker so that a version mentioned
    later in the header prose cannot be mistaken for the baseline itself.
    """
    header = _header_block(text)
    marker = header.find("@")
    scope = header[marker:] if marker >= 0 else header
    match = _VERSION_RE.search(scope)
    return match.group(0) if match else ""


def _table_row_count(text: str) -> int:
    """Return the number of Markdown table rows declared in *text*."""
    return sum(1 for line in _strip_fences(text).splitlines() if _TABLE_ROW_RE.match(line))


class DocumentationMirrorParityTests(unittest.TestCase):
    """Keep the Chinese mirror structurally identical to its English source."""

    def _pairs(self) -> list[tuple[str, str]]:
        return [
            ("docs/TASKS.md", "docs/zh/TASKS.md"),
            ("docs/TECHDEBT.md", "docs/zh/TECHDEBT.md"),
            ("docs/ITERATION_PLAN.md", "docs/zh/ITERATION_PLAN.md"),
        ]

    def _read(self, relative: str) -> str:
        return (_REPO_ROOT / relative).read_text(encoding="utf-8")

    def test_milestone_identifiers_match(self) -> None:
        for english, chinese in self._pairs():
            with self.subTest(document=english):
                english_ids = _milestone_ids(self._read(english))
                chinese_ids = _milestone_ids(self._read(chinese))
                self.assertEqual(
                    english_ids,
                    chinese_ids,
                    f"Milestone identifiers in {chinese} drifted from {english}.",
                )

    def test_baseline_commit_agrees_between_languages(self) -> None:
        """The baseline commit named in the header must be the same in both languages."""
        for english, chinese in (
            ("docs/ITERATION_PLAN.md", "docs/zh/ITERATION_PLAN.md"),
            ("docs/TASKS.md", "docs/zh/TASKS.md"),
        ):
            with self.subTest(document=english):
                english_baseline = _baseline_commit(self._read(english))
                chinese_baseline = _baseline_commit(self._read(chinese))
                self.assertEqual(
                    english_baseline,
                    chinese_baseline,
                    f"The baseline commit in {chinese} drifted from {english}.",
                )

    def test_baseline_version_agrees_between_languages(self) -> None:
        """The release version named in the header must be the same in both languages."""
        for english, chinese in self._pairs():
            with self.subTest(document=english):
                english_version = _baseline_version(self._read(english))
                chinese_version = _baseline_version(self._read(chinese))
                self.assertTrue(
                    english_version,
                    f"{english} does not name a baseline release version in its header.",
                )
                self.assertEqual(
                    english_version,
                    chinese_version,
                    f"The baseline version in {chinese} drifted from {english}.",
                )

    def test_milestone_overview_rows_are_unique(self) -> None:
        for english, _chinese in self._pairs():
            with self.subTest(document=english):
                ids = _milestone_overview_ids(self._read(english))
                seen: set[str] = set()
                duplicates: list[str] = []
                for identifier in ids:
                    if identifier in seen:
                        duplicates.append(identifier)
                    else:
                        seen.add(identifier)
                self.assertEqual(
                    sorted(set(duplicates)),
                    [],
                    f"Duplicate milestone-overview rows in {english}: {duplicates}.",
                )

    def test_milestone_release_versions_match(self) -> None:
        """Every milestone must declare the same release version in both languages."""
        for english, chinese in self._pairs():
            with self.subTest(document=english):
                english_versions = _milestone_release_versions(self._read(english))
                chinese_versions = _milestone_release_versions(self._read(chinese))
                self.assertEqual(
                    english_versions,
                    chinese_versions,
                    f"Milestone release versions in {chinese} drifted from {english}.",
                )

    def test_table_row_counts_match(self) -> None:
        for english, chinese in self._pairs():
            with self.subTest(document=english):
                english_rows = _table_row_count(self._read(english))
                chinese_rows = _table_row_count(self._read(chinese))
                self.assertEqual(
                    english_rows,
                    chinese_rows,
                    f"Table row count in {chinese} drifted from {english}.",
                )

    def test_technical_debt_hotspot_rows_match(self) -> None:
        """Every measured hotspot must be listed identically in both languages."""
        english_rows = _hotspot_rows(self._read("docs/TECHDEBT.md"))
        chinese_rows = _hotspot_rows(self._read("docs/zh/TECHDEBT.md"))
        self.assertGreaterEqual(
            len(english_rows),
            20,
            "The English technical-debt register must list at least 20 measured hotspots.",
        )
        self.assertEqual(
            len(english_rows),
            len(chinese_rows),
            "The Chinese technical-debt register lost measured hotspot rows.",
        )
        for index, (english_row, chinese_row) in enumerate(
            zip(english_rows, chinese_rows, strict=True)
        ):
            with self.subTest(hotspot=index):
                self.assertEqual(
                    english_row,
                    chinese_row,
                    f"Hotspot row {index} in docs/zh/TECHDEBT.md drifted from docs/TECHDEBT.md.",
                )
