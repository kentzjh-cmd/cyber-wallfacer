"""Probe payload provenance helpers shared by the sandbox adapters.

An AttackChain's ``exploit_hypothesis`` is the authoritative exploit artifact for
its Kill Chain gates.  A verification probe may however carry a *mutated*
payload (an encoding variant, or an agent-proposed candidate exploit).  A blocked
mutation only proves that the mutation was rejected; it never proves that the
canonical exploit is blocked, so it must not settle a gate verdict.

These helpers make that attribution explicit and comparable across sandbox
adapters so gate verdicts stay traceable to the exploit they claim to test.
"""

from __future__ import annotations

import urllib.parse

__all__ = ["apply_payload_encoding", "canonical_payload_match"]


def apply_payload_encoding(payload: str, encoding: str) -> str:
    """Return ``payload`` transformed by the sandbox probe ``encoding``."""
    enc = (encoding or "").strip().lower()
    if enc == "unicode":
        return payload.replace("'", "\\u0027").replace('"', "\\u0022")
    if enc == "url":
        return urllib.parse.quote(payload, safe="")
    if enc == "double_url":
        return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")
    return payload


def canonical_payload_match(tested: str, canonical: str | None, encoding: str = "") -> bool:
    """Return True when ``tested`` replays the canonical exploit payload.

    ``encoding`` mirrors the probe transform applied by the sandbox, so an
    encoding variant of the canonical payload is still recognised as canonical.
    """
    if canonical is None:
        return True
    return tested == apply_payload_encoding(canonical, encoding)
