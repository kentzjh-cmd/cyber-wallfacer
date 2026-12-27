"""Regression tests for pstack Round 22: live collector URL secret redaction, HTTP bounds & lab render/target hardening."""

from __future__ import annotations

import http.client
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from wallfacer.collectors.live._http import validate_origin_url
from wallfacer.collectors.live.wazuh import WazuhIndexerClient
from wallfacer.lab.errors import ContainerTargetError, WafProvisioningError
from wallfacer.lab.render import (
    render_bootstrap,
    render_container_bootstrap,
    render_container_run,
    render_qemu_args,
    render_systemd_unit,
)
from wallfacer.lab.target import ContainerTarget, _run
from wallfacer.lab.waf import _send_safeline_mutation


class TestLiveCollectorUrlRedactionAndBounds(unittest.TestCase):
    def test_validate_origin_url_never_leaks_userinfo_password(self) -> None:
        secret = "supersecretpass999"
        with self.assertRaises(ValueError) as ctx:
            validate_origin_url(f"https://admin:{secret}@127.0.0.1:9200", label="Wazuh")
        self.assertNotIn(secret, str(ctx.exception))

    def test_wazuh_indexer_query_alerts_redacts_url_and_catches_http_exception(self) -> None:
        secret = "wazuhpass888"
        bad_client = WazuhIndexerClient(base_url=f"https://admin:{secret}@127.0.0.1:9200")
        now = datetime.now(timezone.utc)
        obs = bad_client.query_alerts(now - timedelta(seconds=10), now)
        self.assertNotIn(secret, obs.query_error)

        client = WazuhIndexerClient(base_url="http://127.0.0.1:9200")
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=http.client.IncompleteRead(b"partial"),
        ):
            obs2 = client.query_alerts(now - timedelta(seconds=10), now)
        self.assertIn("IncompleteRead", obs2.query_error)

    def test_lab_waf_validates_origin_and_catches_http_exception(self) -> None:
        secret = "safelinepass777"
        fake_client = mock.Mock()
        fake_client.base_url = f"https://admin:{secret}@127.0.0.1:9443"
        fake_client.timeout = 5
        fake_client.ensure_token.return_value = "tok"
        fake_client._ssl_context.return_value = None

        with self.assertRaises(WafProvisioningError) as ctx:
            _send_safeline_mutation(fake_client, "POST", "/site", {})
        self.assertNotIn(secret, str(ctx.exception))

        fake_client.base_url = "https://127.0.0.1:9443"
        with mock.patch("urllib.request.urlopen", side_effect=http.client.BadStatusLine("bad")):
            res = _send_safeline_mutation(fake_client, "POST", "/site", {})
        self.assertEqual(res["err"], "unreachable")

        big_resp = mock.MagicMock()
        big_resp.__enter__.return_value = big_resp
        big_resp.__exit__.return_value = False
        big_resp.read.return_value = b"x" * (2 * 1024 * 1024 + 5)
        with mock.patch("urllib.request.urlopen", return_value=big_resp):
            res_big = _send_safeline_mutation(fake_client, "POST", "/site", {})
        self.assertEqual(res_big["err"], "unreachable")


class TestLabRenderHardening(unittest.TestCase):
    def test_render_systemd_unit_escapes_specifiers_and_quotes(self) -> None:
        plain = render_systemd_unit("demo", "app", "/srv/app", "node build/app", "Demo")
        self.assertIn("ExecStart=/bin/sh -c 'node build/app'", plain)

        tricky = render_systemd_unit(
            "demo", "app", "/srv/app", "printf '%s' $HOME \\path", "Demo"
        )
        self.assertIn("ExecStart=/bin/sh -c 'printf \\'%%s\\' $$HOME \\\\path'", tricky)

    def test_render_container_run_validates_volumes_env_keys_and_flags(self) -> None:
        base_doc = {
            "spec": {
                "target": {
                    "image": {"url": "python:3.12-slim"},
                    "container": {"network": "lab-net"},
                }
            }
        }

        bad_vol = {
            "spec": {
                "target": {
                    "image": {"url": "python:3.12-slim"},
                    "container": {
                        "network": "lab-net",
                        "volumes": ["/var/run/docker.sock:/var/run/docker.sock"],
                    },
                }
            }
        }
        with self.assertRaises(ValueError):
            render_container_run(
                bad_vol,
                name="demo",
                publish=[],
                bootstrap_path=Path("/tmp/b.sh"),
                source_tar=Path("/tmp/s.tar.gz"),
            )

        bad_env = {
            "spec": {
                "target": {
                    "image": {"url": "python:3.12-slim"},
                    "container": {"network": "lab-net", "env": {"BAD=KEY": "val"}},
                }
            }
        }
        with self.assertRaises(ValueError):
            render_container_run(
                bad_env,
                name="demo",
                publish=[],
                bootstrap_path=Path("/tmp/b.sh"),
                source_tar=Path("/tmp/s.tar.gz"),
            )

        bad_img = {
            "spec": {
                "target": {
                    "image": {"url": "--privileged"},
                    "container": {"network": "lab-net"},
                }
            }
        }
        with self.assertRaises(ValueError):
            render_container_run(
                bad_img,
                name="demo",
                publish=[],
                bootstrap_path=Path("/tmp/b.sh"),
                source_tar=Path("/tmp/s.tar.gz"),
            )

        args = render_container_run(
            base_doc,
            name="demo",
            publish=[],
            bootstrap_path=Path("/tmp/b.sh"),
            source_tar=Path("/tmp/s.tar.gz"),
        )
        self.assertIn("python:3.12-slim", args)

    def test_bootstrap_registry_and_port_validation(self) -> None:
        doc = {
            "spec": {
                "target": {
                    "runtime": {"kind": "node", "registry": "file:///etc/passwd"},
                    "app": {"port": 3000},
                }
            }
        }
        with self.assertRaises(ValueError):
            render_bootstrap(doc)
        with self.assertRaises(ValueError):
            render_container_bootstrap(doc)

        bad_port_doc = {
            "spec": {
                "target": {
                    "runtime": {"kind": "node"},
                    "app": {"port": "3000;id"},
                }
            }
        }
        with self.assertRaises(ValueError):
            render_bootstrap(bad_port_doc)

    def test_render_qemu_args_doubles_commas_in_paths(self) -> None:
        doc = {
            "spec": {
                "network": {"subnet": "10.0.2.0/24", "gateway": "10.0.2.2", "target_ip": "10.0.2.15"},
                "target": {"name": "demo", "app": {"host_port": 18080, "port": 3000}},
            }
        }
        paths = {
            "disk": Path("/tmp/a,b/disk.qcow2"),
            "seed": Path("/tmp/a,b/seed.iso"),
            "source": Path("/tmp/a,b/src.iso"),
            "serial": Path("/tmp/a,b/serial.sock"),
            "pid": Path("/tmp/a,b/qemu.pid"),
        }
        args = render_qemu_args(doc, paths)
        joined = " ".join(args)
        self.assertIn("file=/tmp/a,,b/disk.qcow2", joined)
        self.assertIn("unix:/tmp/a,,b/serial.sock", joined)


class TestContainerTargetHardening(unittest.TestCase):
    def test_run_redacts_dash_e_env_values_in_error(self) -> None:
        secret = "topsecret_cli_env_val"
        fake_proc = subprocess.CompletedProcess(
            args=["docker"], returncode=1, stdout="", stderr="boom"
        )
        with mock.patch("subprocess.run", return_value=fake_proc):
            with self.assertRaises(ContainerTargetError) as ctx:
                _run(["docker", "run", "-e", f"API_KEY={secret}", "alpine"])
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("API_KEY=[REDACTED]", str(ctx.exception))

    def test_secret_env_rejects_invalid_env_name(self) -> None:
        builder = mock.Mock()
        builder.target = {"runtime": {"secret_env": {"BAD=KEY": "MY_SECRET"}}}
        builder.secrets = {"MY_SECRET": "val123"}
        builder.spec = {}
        builder.document = {}
        target = ContainerTarget(builder)
        with self.assertRaises(ContainerTargetError):
            target.secret_env()

    def test_publish_rules_preserves_ipv6_loopback(self) -> None:
        builder = mock.Mock()
        builder.target = {}
        builder.spec = {"network": {"gateway": "172.30.0.1"}}
        builder.document = {
            "spec": {
                "network": {"gateway": "172.30.0.1"},
                "target": {
                    "app": {"host_port": 18080, "port": 3000},
                    "container": {"publish": ["[::1]:18080:3000"]},
                },
            }
        }
        target = ContainerTarget(builder)
        rules = target.publish_rules()
        self.assertIn("[::1]:18080:3000", rules)


if __name__ == "__main__":
    unittest.main()
