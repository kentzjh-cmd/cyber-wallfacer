"""Unit tests for pure-stdlib structured logging and context propagation."""

from __future__ import annotations

import io
import json
import logging
import os
import sys
import unittest
from unittest.mock import patch

from wallfacer.observability import (
    JsonLineFormatter,
    configure_logging,
    configure_logging_from_env,
    current_log_context,
    get_logger,
    log_context,
)


class TestObservability(unittest.TestCase):
    def _restore_wallfacer_logger(self, orig_handlers: list[logging.Handler], orig_level: int, orig_propagate: bool) -> None:
        root = logging.getLogger("wallfacer")
        root.handlers.clear()
        for handler in orig_handlers:
            root.addHandler(handler)
        root.setLevel(orig_level)
        root.propagate = orig_propagate

    def setUp(self) -> None:
        root = logging.getLogger("wallfacer")
        self.addCleanup(
            self._restore_wallfacer_logger,
            list(root.handlers),
            root.level,
            root.propagate,
        )

    def test_log_context_nesting_and_reset(self) -> None:
        self.assertEqual(current_log_context(), {})
        with log_context(run_id="run-1", project_id="proj-a"):
            self.assertEqual(
                current_log_context(),
                {"run_id": "run-1", "project_id": "proj-a"},
            )
            with log_context(chain_id="chain-9", project_id="proj-b"):
                self.assertEqual(
                    current_log_context(),
                    {"run_id": "run-1", "project_id": "proj-b", "chain_id": "chain-9"},
                )
            self.assertEqual(
                current_log_context(),
                {"run_id": "run-1", "project_id": "proj-a"},
            )
        self.assertEqual(current_log_context(), {})

    def test_json_line_formatter_serializes_context_and_fields(self) -> None:
        stream = io.StringIO()
        configure_logging(level="INFO", stream=stream, json_format=True)
        logger = get_logger("tests.sample")

        with log_context(run_id="r-42", project_id="demo", chain_id="c-1"):
            logger.info(
                "Probe completed",
                extra={"event": "probe.done", "fields": {"status": 403, "blocked": True}},
            )

        lines = [line for line in stream.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        record = json.loads(lines[0])
        self.assertEqual(record["level"], "INFO")
        self.assertEqual(record["logger"], "wallfacer.tests.sample")
        self.assertEqual(record["message"], "Probe completed")
        self.assertEqual(record["run_id"], "r-42")
        self.assertEqual(record["project_id"], "demo")
        self.assertEqual(record["chain_id"], "c-1")
        self.assertEqual(record["event"], "probe.done")
        self.assertEqual(record["fields"], {"status": 403, "blocked": True})
        self.assertIn("ts", record)

    def test_json_line_formatter_includes_exception_info(self) -> None:
        formatter = JsonLineFormatter()
        logger = get_logger("tests.exc")
        try:
            raise ValueError("boom")
        except ValueError:
            record = logger.makeRecord(
                logger.name,
                logging.ERROR,
                __file__,
                1,
                "Failure occurred",
                (),
                sys.exc_info(),
            )
        parsed = json.loads(formatter.format(record))
        self.assertEqual(parsed["level"], "ERROR")
        self.assertIn("ValueError: boom", parsed["exc_info"])

    def test_configure_logging_is_idempotent_and_env_controlled(self) -> None:
        stream1 = io.StringIO()
        stream2 = io.StringIO()
        configure_logging(level="WARNING", stream=stream1, json_format=True)
        root = configure_logging(level="INFO", stream=stream2, json_format=False)
        managed = [h for h in root.handlers if getattr(h, "_wallfacer_managed", False)]
        self.assertEqual(len(managed), 1)

        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(configure_logging_from_env())

        with patch.dict(
            os.environ,
            {"WALLFACER_LOG_LEVEL": "DEBUG", "WALLFACER_LOG_FORMAT": "json"},
            clear=True,
        ):
            configured = configure_logging_from_env()
            self.assertIsNotNone(configured)
            if configured is not None:
                self.assertEqual(configured.level, logging.DEBUG)


if __name__ == "__main__":
    unittest.main()
