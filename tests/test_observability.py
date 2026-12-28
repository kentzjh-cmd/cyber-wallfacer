"""Unit tests for pure-stdlib structured logging and context propagation."""

from __future__ import annotations

import io
import json
import logging
import os
import sys
import unittest
from unittest.mock import patch

from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    GateVerdict,
    KillChainStage,
    NodeType,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.observability import (
    JsonLineFormatter,
    RedactingTextFormatter,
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

    def test_formatters_redact_secrets_in_message_fields_and_traceback(self) -> None:
        json_formatter = JsonLineFormatter()
        text_formatter = RedactingTextFormatter("%(levelname)s %(message)s")
        logger = get_logger("tests.redact")
        secret_key = "AKIAIOSFODNN7EXAMPLE"
        try:
            raise RuntimeError(f"auth failed with Bearer topsecret123 and {secret_key}")
        except RuntimeError:
            record = logger.makeRecord(
                logger.name,
                logging.ERROR,
                __file__,
                1,
                f"Call failed api_key=sk-test-9999 {secret_key}",
                (),
                sys.exc_info(),
                extra={
                    "event": "test.error",
                    "fields": {"token": "raw-token-value", "nested": {"password": "pw"}},
                },
            )

        json_payload = json.loads(json_formatter.format(record))
        self.assertNotIn(secret_key, json_payload["message"])
        self.assertNotIn("sk-test-9999", json_payload["message"])
        self.assertNotIn("raw-token-value", json.dumps(json_payload["fields"]))
        self.assertNotIn("topsecret123", json_payload["exc_info"])
        self.assertNotIn(secret_key, json_payload["exc_info"])

        text_line = text_formatter.format(record)
        self.assertNotIn(secret_key, text_line)
        self.assertNotIn("topsecret123", text_line)

    def test_workbench_startup_configures_logging_and_pipeline_binds_run_and_chain_ids(self) -> None:
        from wallfacer.graph import SecurityGraph
        from wallfacer.sandbox.local import LocalRuleSandbox
        from wallfacer.sandbox.probe_dispatcher import AsyncProbeDispatcher
        from wallfacer.service import WorkspacePipelineService
        from wallfacer.web import WebServerConfig
        from wallfacer.web.server import create_workbench_server

        stream = io.StringIO()
        with patch.dict(os.environ, {"WALLFACER_LOG_LEVEL": "INFO"}, clear=False):
            with patch("sys.stderr", io.StringIO()):
                srv = create_workbench_server((), config=WebServerConfig(port=0))
                srv.server_close()
            root = logging.getLogger("wallfacer")
            self.assertEqual(root.level, logging.INFO)

        configure_logging(level="INFO", stream=stream, json_format=True)

        class _LoggingSandbox(LocalRuleSandbox):
            def replay_task(self, chain, task, cancel_event=None):  # type: ignore[override]
                get_logger("tests.sandbox").info("sandbox probe", extra={"event": "sandbox.probe"})
                return super().replay_task(chain, task, cancel_event=cancel_event)

        graph = SecurityGraph()
        sink = SecurityNode(
            "sink-1",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "exec",
            attributes={"file": "app.py", "line": 1, "vuln_type": "CMD_INJECTION"},
            project_id="proj-log",
        )
        graph.upsert_node(sink)
        chain = AttackChain(
            chain_id="chain-log-1",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="g-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    node_id="waf-1",
                    description="waf",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            project_id="proj-log",
        )
        ws = WorkspaceConfig(project_id="proj-log", name="LogTest", root_dir=".")
        with self.assertRaisesRegex(ValueError, "wallfacer\\.legacy"):
            WorkspacePipelineService().collaborate(
                ws,
                graph,
                sandbox=_LoggingSandbox(graph),
                initial_chains=[chain],
            )
        # Mainstream AsyncProbeDispatcher binds run_id & chain_id around sandbox probes.
        from wallfacer.models import VerificationTask
        from wallfacer.observability import log_context

        dispatcher = AsyncProbeDispatcher(_LoggingSandbox(graph), max_workers=1)
        try:
            with log_context(project_id="proj-log", run_id="run-log-1"):
                dispatcher.execute_task(
                    chain,
                    VerificationTask(
                        intent_id="t-log-1",
                        chain_id=chain.chain_id,
                        gate_id="g-waf",
                        stage=KillChainStage.WAF_BYPASS,
                        project_id="proj-log",
                    ),
                )
        finally:
            dispatcher.shutdown()

        records = [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]
        probe_records = [r for r in records if r.get("event") == "sandbox.probe"]
        self.assertGreaterEqual(len(probe_records), 1)
        for rec in probe_records:
            self.assertEqual(rec.get("project_id"), "proj-log")
            self.assertEqual(rec.get("run_id"), "run-log-1")
            self.assertEqual(rec.get("chain_id"), "chain-log-1")


if __name__ == "__main__":
    unittest.main()
