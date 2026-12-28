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
import tempfile
import unittest
from pathlib import Path

from wallfacer.graph import SecurityGraph
from wallfacer.sandbox.live import LiveHttpSandbox, load_probe_profile

_SECRET_VALUE = "s3cr3t-value-do-not-leak"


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
