"""Guard tests keeping the public CLI command registry aligned with the real parser.

``wallfacer.cli.CLI_COMMANDS`` is a public, importable description of the command
surface. It is used by documentation and by external tooling, so it must list exactly
the top-level commands that ``wallfacer.cli.app`` actually registers, with the same
sub-commands. These tests fail as soon as one side gains or loses a command.
"""

from __future__ import annotations

import argparse
import unittest

from wallfacer.cli import CLI_COMMANDS
from wallfacer.cli.app import _build_parser


def _top_level_choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    """Return the top-level sub-command mapping registered on *parser*."""
    group_actions = parser._subparsers._group_actions  # noqa: SLF001
    for action in group_actions:
        choices = getattr(action, "choices", None)
        if choices:
            return choices
    raise AssertionError("The CLI parser exposes no top-level sub-commands.")


def _sub_choices(sub_parser: argparse.ArgumentParser) -> set[str]:
    """Return the sub-command names registered on *sub_parser* (empty when flat)."""
    group = sub_parser._subparsers  # noqa: SLF001
    if group is None:
        return set()
    for action in group._group_actions:  # noqa: SLF001
        choices = getattr(action, "choices", None)
        if choices:
            return set(choices)
    return set()


class CliCommandRegistryTests(unittest.TestCase):
    def test_registry_matches_parser_top_level_commands(self) -> None:
        registered = set(_top_level_choices(_build_parser()))
        registry = {spec.name for spec in CLI_COMMANDS}
        self.assertEqual(
            registry,
            registered,
            "wallfacer.cli.CLI_COMMANDS must list exactly the commands the parser "
            f"registers. Missing: {sorted(registered - registry)}; "
            f"stale: {sorted(registry - registered)}.",
        )

    def test_registry_subcommands_match_parser(self) -> None:
        choices = _top_level_choices(_build_parser())
        for spec in CLI_COMMANDS:
            with self.subTest(command=spec.name):
                self.assertEqual(
                    set(spec.subcommands),
                    _sub_choices(choices[spec.name]),
                    f"Sub-commands of '{spec.name}' drifted from the parser.",
                )

    def test_every_registry_entry_has_a_summary(self) -> None:
        for spec in CLI_COMMANDS:
            with self.subTest(command=spec.name):
                self.assertTrue(spec.summary.strip(), "Command summary must not be empty.")
                self.assertEqual(
                    spec.summary,
                    spec.summary.strip(),
                    "Command summary must not carry surrounding whitespace.",
                )


if __name__ == "__main__":
    unittest.main()
