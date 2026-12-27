"""Regression tests for Round 7 pstack fixes: CLI BrokenPipe, Go handler unwrap, Twin prefix, TS return type, EDR JSON, web Decision Summary."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.cli.app import main as cli_main
from wallfacer.collectors.code_go import _unwrap_handler_chain
from wallfacer.collectors.code_ts import _find_block_end
from wallfacer.collectors.edr import EdrCollector
from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig
from wallfacer.sandbox.twin.contract import TwinContract, TwinRoute
from wallfacer.sandbox.twin.server import TwinHttpServer
from wallfacer.sandbox.twin.waf_shim import WafRuleShim


class PstackRound7Tests(unittest.TestCase):
    def test_cli_returns_zero_on_broken_pipe(self) -> None:
        with mock.patch("wallfacer.cli.app.handle_doctor", side_effect=BrokenPipeError()):
            rc = cli_main(["doctor"])
        self.assertEqual(rc, 0)

    def test_go_unwrap_handler_chain_skips_trailing_literals(self) -> None:
        handler, wrappers = _unwrap_handler_chain('monkey(loginHandler, "")')
        self.assertEqual(handler, "loginHandler")
        self.assertEqual(wrappers, ["monkey"])

        handler2, wrappers2 = _unwrap_handler_chain('monkey(resourceGetHandler, "/api/resources")')
        self.assertEqual(handler2, "resourceGetHandler")
        self.assertEqual(wrappers2, ["monkey"])

        # middleware(cfg, handler) still unwraps the last non-literal arg.
        handler3, wrappers3 = _unwrap_handler_chain("authWrap(cfg, h.GetOrder)")
        self.assertEqual(handler3, "h.GetOrder")
        self.assertEqual(wrappers3, ["authWrap"])

    def test_twin_server_enforces_waf_and_direct_prefix_boundaries(self) -> None:
        contract = TwinContract(
            contract_id="c1",
            routes=(TwinRoute(path="/items", methods=("GET",), default_status=200, default_body="ok"),),
        )
        srv = TwinHttpServer(contract, WafRuleShim(()))
        self.addCleanup(srv._server.server_close)
        st_bad_waf, _, _ = srv._handle_request(
            method="GET", raw_path="/wafer/items", query="", headers={}, body=""
        )
        st_bad_direct, _, _ = srv._handle_request(
            method="GET", raw_path="/directory/items", query="", headers={}, body=""
        )
        st_ok_waf, _, _ = srv._handle_request(
            method="GET", raw_path="/waf/items", query="", headers={}, body=""
        )
        st_ok_direct, _, _ = srv._handle_request(
            method="GET", raw_path="/direct/items", query="", headers={}, body=""
        )
        self.assertEqual(st_bad_waf, 404)
        self.assertEqual(st_bad_direct, 404)
        self.assertEqual(st_ok_waf, 200)
        self.assertEqual(st_ok_direct, 200)

    def test_ts_find_block_end_ignores_return_type_generic_braces(self) -> None:
        lines = [
            "async function getUser(req: Request): Promise<{ id: number; name: string }> {",
            "  const x = 1;",
            "  return { id: x, name: 'a' };",
            "}",
            "function nextFn() {",
            "  return 2;",
            "}",
        ]
        self.assertEqual(_find_block_end(lines, 0), 4)

    def test_edr_collector_skips_malformed_json_and_non_dict_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "bad_json.json").write_text("{not valid json", encoding="utf-8")
            (p / "list_root.json").write_text('["unexpected"]', encoding="utf-8")
            (p / "mixed.json").write_text(
                json.dumps(
                    {
                        "provider": "wazuh",
                        "policies": ["bad-entry", {"policy_id": "pol-1", "policy_mode": "block"}],
                        "agents": [123, {"no_id": True}, {"agent_id": "ag-1", "host": "h1"}],
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="edr",
                layer=ControlLayer.EDR,
                provider="wazuh",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=str(p),
            )
            nodes, _edges = EdrCollector().collect(cfg, project_id="p")
            ids = {n.node_id for n in nodes}
            self.assertEqual(ids, {"pol-1", "ag-1"})


if __name__ == "__main__":
    unittest.main()
