"""Regression tests for shared read-only live collector HTTP helpers."""

from __future__ import annotations

import ssl
import unittest
import urllib.parse

from wallfacer.collectors.live._http import (
    NoRedirectHandler,
    build_ssl_context,
    read_bounded,
    safe_host_label,
    validate_origin_url,
)


class _SizedResp:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self, n: int) -> bytes:
        return self._data[:n]


class _NoArgResp:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self) -> bytes:
        return self._data


class LiveHttpHelpersTests(unittest.TestCase):
    def test_build_ssl_context_modes(self) -> None:
        ctx_strict = build_ssl_context(verify_tls=True)
        self.assertEqual(ctx_strict.verify_mode, ssl.CERT_REQUIRED)
        ctx_insecure = build_ssl_context(verify_tls=False)
        self.assertEqual(ctx_insecure.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx_insecure.check_hostname)
        with self.assertRaises(FileNotFoundError):
            build_ssl_context(ca_bundle="/nonexistent/ca.pem")

    def test_validate_origin_url_rejects_bad_origins(self) -> None:
        parsed = validate_origin_url("https://api.example.com:8443", label="Test")
        self.assertEqual(safe_host_label(parsed), "api.example.com:8443")
        parsed_no_port = validate_origin_url("http://localhost", label="Test")
        self.assertEqual(safe_host_label(parsed_no_port), "localhost")
        for bad in (
            "ftp://example.com",
            "https://user:pass@example.com",
            "https://example.com?foo=bar",
            "https://example.com#frag",
            "not-a-url",
        ):
            with self.assertRaises(ValueError, msg=bad):
                validate_origin_url(bad, label="Test")

    def test_read_bounded_and_no_redirect(self) -> None:
        self.assertEqual(read_bounded(_SizedResp(b"hello"), 5, label="Test"), b"hello")
        self.assertEqual(read_bounded(_NoArgResp(b"hi"), 5, label="Test"), b"hi")
        with self.assertRaises(ValueError):
            read_bounded(_SizedResp(b"abcdef"), 5, label="Test")
        handler = NoRedirectHandler()
        self.assertIsNone(
            handler.redirect_request(
                None,  # type: ignore[arg-type]
                None,
                302,
                "Found",
                {},
                urllib.parse.urljoin("https://a", "/b"),
            )
        )


if __name__ == "__main__":
    unittest.main()
