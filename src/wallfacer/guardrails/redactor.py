"""Zero-dependency secret and credential redaction guardrails."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any, Protocol


class Redactor(Protocol):
    """Contract for stripping secrets and credentials before LLM prompt assembly."""

    def redact_text(self, text: str) -> str:
        """Return ``text`` with detected credentials replaced by deterministic placeholders."""
        ...

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        """Recursively redact sensitive string values inside a nested mapping."""
        ...


class RegexRedactor:
    """Zero-dependency regex redactor for cloud keys, tokens, passwords, and private keys."""

    _PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
        (
            re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                re.DOTALL,
            ),
            "[REDACTED_PRIVATE_KEY]",
        ),
        (
            re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*",
            ),
            "[REDACTED_PRIVATE_KEY]",
        ),
        (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_ACCESS_KEY]"),
        (re.compile(r"\bLTAI[0-9A-Za-z]{12,24}\b"), "[REDACTED_ALIYUN_ACCESS_KEY]"),
        (
            re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
            r"\1[REDACTED_TOKEN]",
        ),
        (
            re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/]{8,}={0,2}"),
            r"\1[REDACTED_TOKEN]",
        ),
        (
            re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+:[^/\s@]+)@"),
            r"\1[REDACTED_SECRET]@",
        ),
        (
            re.compile(
                r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[po]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,})\b"
            ),
            "[REDACTED_TOKEN]",
        ),
        (
            re.compile(
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
            ),
            "[REDACTED_TOKEN]",
        ),
        (
            re.compile(
                r"(?i)(?<![a-z0-9_:])([a-z0-9_]*?(?:api[_-]?key|secret|password|passwd"
                r"|access[_-]?token|auth[_-]?token|secret[_-]?key|token))"
                r"([\"']?\s*[:=]\s*[\"']?)([^\s\"',;}{]+)"
            ),
            r"\1\2[REDACTED_SECRET]",
        ),
    )

    _SENSITIVE_KEY_PATTERN = re.compile(
        r"(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key|access[_-]?key|authorization|cookie|set[_-]?cookie|credential|session[_-]?id)"
    )
    _FULLY_REDACTED_RE = re.compile(r"^\[REDACTED_[A-Z_]+\]$")

    def redact_text(self, text: str) -> str:
        """Mask known credential patterns in ``text``."""
        redacted = text
        for pattern, replacement in self._PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        return redacted

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        """Recursively mask credentials in nested dictionaries and lists."""
        return self._redact_mapping(data, allow_declarative_extractors=False)

    def _redact_mapping(self, data: dict[str, Any], *, allow_declarative_extractors: bool) -> dict[str, Any]:
        masked: dict[str, Any] = {}
        for key, val in data.items():
            key_str = str(key)
            redacted_val = (
                self._redact_mapping(val, allow_declarative_extractors=True)
                if key_str == "extract_fields" and isinstance(val, dict)
                else self._redact_value(val)
            )
            if self._SENSITIVE_KEY_PATTERN.search(key_str):
                if isinstance(redacted_val, str):
                    is_extractor = allow_declarative_extractors and redacted_val.startswith(("json:", "regex:"))
                    if not is_extractor and not self._FULLY_REDACTED_RE.match(redacted_val):
                        redacted_val = "[REDACTED_SECRET]"
                elif isinstance(redacted_val, list):
                    redacted_val = ["[REDACTED_SECRET]" if isinstance(i, str) and not self._FULLY_REDACTED_RE.match(i) else i for i in redacted_val]
                elif isinstance(redacted_val, tuple):
                    redacted_val = tuple("[REDACTED_SECRET]" if isinstance(i, str) and not self._FULLY_REDACTED_RE.match(i) else i for i in redacted_val)
            masked[key] = redacted_val
        return masked

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return self.redact_mapping(value)
        if isinstance(value, list):
            return [self._redact_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._redact_value(item) for item in value)
        return value


class LiteralSecretRedactor(RegexRedactor):
    """Redactor that also masks literal secret values.

    The generic credential patterns cannot recognise an opaque value such as
    a dynamically acquired login token or a session cookie, so every value that
    was resolved from the workspace secret environment is masked literally.
    """

    def __init__(self, secret_values: Sequence[str] = (), *, min_length: int = 1) -> None:
        """Store the literal secret values that must never appear in output."""
        self._min_length = max(1, int(min_length))
        unique = dict.fromkeys(str(v) for v in secret_values if str(v) and len(str(v)) >= self._min_length)
        self._literals: tuple[str, ...] = tuple(sorted(unique, key=len, reverse=True))

    def add_secrets(self, secret_values: Sequence[str]) -> None:
        """Append additional literal secret values (e.g. dynamic login tokens)."""
        additions = [str(v) for v in secret_values if str(v) and len(str(v)) >= self._min_length]
        if additions:
            self._literals = tuple(sorted(dict.fromkeys((*self._literals, *additions)), key=len, reverse=True))

    def redact_text(self, text: str) -> str:
        """Mask the known credential patterns and every literal secret value."""
        redacted = super().redact_text(text)
        for literal in self._literals:
            if literal in redacted:
                redacted = redacted.replace(literal, "[REDACTED_SECRET]")
        return redacted


__all__ = ["LiteralSecretRedactor", "Redactor", "RegexRedactor"]
