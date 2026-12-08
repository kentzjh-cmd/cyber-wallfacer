"""Unit tests for the secret injection paths of the platform.

Two generic capabilities are covered:

* a verification environment may declare the secret environment of its target
  by variable name only; the values are resolved from the workspace
  .env.local and handed to docker through a 0600 env file, so they never
  appear in a process argument or in an error message,
* a probe profile may refer to a secret by name; the value is resolved when
  the profile is loaded and masked from every evidence artefact.
"""

from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path

from wallfacer.graph import SecurityGraph
from wallfacer.lab import LabBuilder, render_container_run
from wallfacer.lab.errors import ContainerTargetError
from wallfacer.lab.template import validate_document
from wallfacer.sandbox.live import LiveHttpSandbox, load_probe_profile

_SECRET_VALUE = "s3cr3t-value-do-not-leak"


def _container_document() -> dict:
    """Return a container target document that declares one secret variable."""
    return {
        "apiVersion": "wallfacer.dev/v1",
        "kind": "VerificationEnvironment",
        "metadata": {"name": "secret-demo"},
        "spec": {
            "network": {
                "name": "lab-shared",
                "subnet": "172.21.0.0/16",
                "gateway": "172.21.0.1",
            },
            "components": [],
            "target": {
                "kind": "container",
                "name": "secret-target",
                "hostname": "secret-target.lab.local",
                "image": {"url": "python:3.11-slim", "os": "debian-trixie"},
                "container": {"network": "lab-shared", "workdir": "/srv/app"},
                "app": {"port": 8888, "host_port": 18099},
                "source": {"repo": "https://example.invalid/app.git", "dir": "app"},
                "runtime": {
                    "kind": "python",
                    "install": "true",
                    "start": "true",
                    "env": {"APP_MODE": "lab"},
                    "secret_env": {"APP_SECRET": "APP_SECRET"},
                },
                "health": {"path": "/healthz", "expect_status": 200},
                "packages": ["curl"],
            },
        },
    }


def _probe_document() -> dict:
    """Return a probe profile that refers to one secret in every carrier."""
    return {
        "profile_id": "secret-probe",
        "waf": {"base_url": "http://127.0.0.1:8081"},
        "direct": {"base_url": "http://127.0.0.1:18081"},
        "probes": [
            {
                "probe_id": "signed-request",
                "vuln_type": "SSRF",
                "entry_point": "/image",
                "method": "GET",
                "params": {"url": "http://target:8888/icon.svg", "h": "${TOKEN}"},
                "headers": {"X-Signature": "${TOKEN}"},
                "body": "signature=${TOKEN}",
                "sink": {"type": "body_regex", "value": "<svg"},
            }
        ],
    }


class SecretEnvDeclarationTests(unittest.TestCase):
    """The template may name the secret variables of a target, never their values."""

    def test_valid_secret_env_is_accepted(self) -> None:
        errors = validate_document(_container_document())
        self.assertEqual([e for e in errors if "secret_env" in e], [])

    def test_invalid_environment_name_is_rejected(self) -> None:
        document = _container_document()
        document["spec"]["target"]["runtime"]["secret_env"] = {"APP-SECRET": "APP_SECRET"}
        errors = validate_document(document)
        self.assertTrue(any("secret_env" in e for e in errors), errors)

    def test_invalid_secret_variable_name_is_rejected(self) -> None:
        document = _container_document()
        document["spec"]["target"]["runtime"]["secret_env"] = {"APP_SECRET": "1BAD"}
        errors = validate_document(document)
        self.assertTrue(any("secret_env" in e for e in errors), errors)

    def test_secret_env_must_be_a_mapping(self) -> None:
        document = _container_document()
        document["spec"]["target"]["runtime"]["secret_env"] = ["APP_SECRET"]
        errors = validate_document(document)
        self.assertTrue(any("secret_env" in e for e in errors), errors)


class ContainerSecretEnvTests(unittest.TestCase):
    """The secret values reach the container without ever entering the argv."""

    def test_env_file_is_private_and_holds_the_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            builder = LabBuilder(
                _container_document(),
                Path(tmp),
                secrets={"APP_SECRET": _SECRET_VALUE},
            )
            env_file = builder.container_target().write_secret_env_file()
            self.assertIsNotNone(env_file)
            assert env_file is not None
            mode = stat.S_IMODE(env_file.stat().st_mode)
            self.assertEqual(mode, 0o600)
            content = env_file.read_text(encoding="utf-8")
            self.assertIn("APP_SECRET=", content)
            self.assertIn(_SECRET_VALUE, content)

    def test_secret_value_never_enters_the_docker_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            builder = LabBuilder(
                _container_document(),
                Path(tmp),
                secrets={"APP_SECRET": _SECRET_VALUE},
            )
            target = builder.container_target()
            env_file = target.write_secret_env_file()
            arguments = render_container_run(
                _container_document(),
                name="secret-target",
                bootstrap_path=Path(tmp) / "bootstrap.sh",
                source_tar=Path(tmp) / "src.tar.gz",
                publish=[],
                env_file=env_file,
            )
            self.assertIn("--env-file", arguments)
            self.assertNotIn(_SECRET_VALUE, arguments)
            self.assertNotIn(_SECRET_VALUE, " ".join(arguments))

    def test_missing_secret_fails_and_leaks_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            builder = LabBuilder(_container_document(), Path(tmp), secrets={})
            with self.assertRaises(ContainerTargetError) as ctx:
                builder.container_target().write_secret_env_file()
            message = str(ctx.exception)
            self.assertIn("APP_SECRET", message)
            self.assertNotIn(_SECRET_VALUE, message)


class ProbeSecretInterpolationTests(unittest.TestCase):
    """A probe refers to a secret by name and the value stays out of sight."""

    def _write_profile(self, tmp: str) -> Path:
        path = Path(tmp) / "probes.json"
        path.write_text(json.dumps(_probe_document()), encoding="utf-8")
        return path

    def test_placeholders_are_resolved_in_every_carrier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = load_probe_profile(
                self._write_profile(tmp),
                secrets={"TOKEN": "deadbeef"},
            )
            probe = profile.probes[0]
            self.assertEqual(probe.params["h"], "deadbeef")
            self.assertEqual(probe.headers["X-Signature"], "deadbeef")
            self.assertEqual(probe.body, "signature=deadbeef")
            self.assertEqual(profile.secret_values, ("deadbeef",))

    def test_unknown_secret_is_reported_with_probe_and_variable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx:
                load_probe_profile(self._write_profile(tmp), secrets={})
            message = str(ctx.exception)
            self.assertIn("signed-request", message)
            self.assertIn("TOKEN", message)

    def test_resolved_secret_is_masked_in_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = load_probe_profile(
                self._write_profile(tmp),
                secrets={"TOKEN": "deadbeef"},
            )
            sandbox = LiveHttpSandbox(SecurityGraph(), profile=profile)
            redacted = sandbox._redactor.redact_text(
                "http://127.0.0.1:8081/image?url=http://target/icon.svg&h=deadbeef"
            )
            self.assertNotIn("deadbeef", redacted)
            self.assertIn("[REDACTED_SECRET]", redacted)


if __name__ == "__main__":
    unittest.main()
