"""Controlled vulnerability vocabulary, CWE extraction, and rule classification.

Phase 0 has to answer one question consistently across its finding sources
(SARIF from external SAST engines, LLM agent): *what kind of weakness is this?* Free-form
labels (``python.lang.security.audit.templates-injection``, ``RCE``, ``"path
traversal"``) make that impossible to measure, so every finding is mapped onto
the :class:`~wallfacer.models.VulnType` vocabulary.

The mapping is deliberately layered, strongest signal first:

1. **CWE** — ``CWE-95`` in a SARIF rule's ``cwe`` property or ``tags`` is
   authoritative and beats every textual hint.
2. **Explicit label** — a ``vuln_type`` property supplied by the producer.
3. **Rule id / message tokens** — a last-resort heuristic over the rule id and
   the diagnostic message.

Nothing is thrown away: the original label is preserved as ``vuln_type_raw`` so
the graph stays auditable, and the rule set that produced a finding is recorded
in ``ruleset`` / ``ruleset_version``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from wallfacer.models import VulnType

__all__ = [
    "AGENT_RULESET",
    "AGENT_RULESET_VERSION",
    "CWE_TO_VULN_TYPE",
    "classify_vuln_type",
    "extract_cwes",
    "normalize_vuln_type",
    "vuln_type_from_cwes",
]

AGENT_RULESET = "wallfacer-code-audit"
"""Rule-set identifier for findings written by the LLM code-audit agent."""

AGENT_RULESET_VERSION = "v1"
"""Version of the LLM code-audit agent finding contract."""

CWE_TO_VULN_TYPE: dict[str, VulnType] = {
    "CWE-16": VulnType.MISCONFIG,
    "CWE-22": VulnType.PATH_TRAVERSAL,
    "CWE-23": VulnType.PATH_TRAVERSAL,
    "CWE-36": VulnType.PATH_TRAVERSAL,
    "CWE-73": VulnType.PATH_TRAVERSAL,
    "CWE-77": VulnType.CMD_INJECTION,
    "CWE-78": VulnType.CMD_INJECTION,
    "CWE-79": VulnType.XSS,
    "CWE-80": VulnType.XSS,
    "CWE-89": VulnType.SQLI,
    "CWE-94": VulnType.CODE_EXEC,
    "CWE-95": VulnType.CODE_EXEC,
    "CWE-183": VulnType.MISCONFIG,
    "CWE-259": VulnType.HARDCODED_SECRET,
    "CWE-284": VulnType.IDOR,
    "CWE-287": VulnType.AUTH_BYPASS,
    "CWE-295": VulnType.WEAK_CRYPTO,
    "CWE-306": VulnType.AUTH_BYPASS,
    "CWE-321": VulnType.HARDCODED_SECRET,
    "CWE-326": VulnType.WEAK_CRYPTO,
    "CWE-327": VulnType.WEAK_CRYPTO,
    "CWE-328": VulnType.WEAK_CRYPTO,
    "CWE-330": VulnType.WEAK_CRYPTO,
    "CWE-338": VulnType.WEAK_CRYPTO,
    "CWE-352": VulnType.CSRF,
    "CWE-470": VulnType.CODE_EXEC,
    "CWE-502": VulnType.DESERIALIZATION,
    "CWE-564": VulnType.SQLI,
    "CWE-601": VulnType.OPEN_REDIRECT,
    "CWE-611": VulnType.XXE,
    "CWE-639": VulnType.IDOR,
    "CWE-798": VulnType.HARDCODED_SECRET,
    "CWE-862": VulnType.IDOR,
    "CWE-863": VulnType.IDOR,
    "CWE-918": VulnType.SSRF,
    "CWE-942": VulnType.MISCONFIG,
    "CWE-1336": VulnType.SSTI,
}
"""Authoritative CWE to vulnerability-class mapping."""

_ALIASES: dict[str, VulnType] = {
    "sqli": VulnType.SQLI,
    "sql": VulnType.SQLI,
    "sql_injection": VulnType.SQLI,
    "sql_query_injection": VulnType.SQLI,
    "cmd": VulnType.CMD_INJECTION,
    "cmdi": VulnType.CMD_INJECTION,
    "cmd_injection": VulnType.CMD_INJECTION,
    "command_injection": VulnType.CMD_INJECTION,
    "os_command_injection": VulnType.CMD_INJECTION,
    "command_execution": VulnType.CMD_INJECTION,
    "path_traversal": VulnType.PATH_TRAVERSAL,
    "directory_traversal": VulnType.PATH_TRAVERSAL,
    "file_inclusion": VulnType.PATH_TRAVERSAL,
    "lfi": VulnType.PATH_TRAVERSAL,
    "code_exec": VulnType.CODE_EXEC,
    "code_execution": VulnType.CODE_EXEC,
    "code_injection": VulnType.CODE_EXEC,
    "unsafe_reflection": VulnType.CODE_EXEC,
    "eval": VulnType.CODE_EXEC,
    "rce": VulnType.CODE_EXEC,
    "remote_code_execution": VulnType.CODE_EXEC,
    "ssrf": VulnType.SSRF,
    "server_side_request_forgery": VulnType.SSRF,
    "xss": VulnType.XSS,
    "cross_site_scripting": VulnType.XSS,
    "ssti": VulnType.SSTI,
    "template_injection": VulnType.SSTI,
    "server_side_template_injection": VulnType.SSTI,
    "xxe": VulnType.XXE,
    "xml_external_entity": VulnType.XXE,
    "deserialization": VulnType.DESERIALIZATION,
    "insecure_deserialization": VulnType.DESERIALIZATION,
    "unsafe_deserialization": VulnType.DESERIALIZATION,
    "open_redirect": VulnType.OPEN_REDIRECT,
    "unvalidated_redirect": VulnType.OPEN_REDIRECT,
    "idor": VulnType.IDOR,
    "bola": VulnType.IDOR,
    "bfla": VulnType.IDOR,
    "broken_access_control": VulnType.IDOR,
    "broken_object_level_authorization": VulnType.IDOR,
    "broken_function_level_authorization": VulnType.IDOR,
    "missing_authorization": VulnType.IDOR,
    "privilege_escalation": VulnType.IDOR,
    "auth_bypass": VulnType.AUTH_BYPASS,
    "authentication_bypass": VulnType.AUTH_BYPASS,
    "missing_authentication": VulnType.AUTH_BYPASS,
    "missing_auth": VulnType.AUTH_BYPASS,
    "unauthenticated_access": VulnType.AUTH_BYPASS,
    "csrf": VulnType.CSRF,
    "cross_site_request_forgery": VulnType.CSRF,
    "weak_crypto": VulnType.WEAK_CRYPTO,
    "weak_cryptography": VulnType.WEAK_CRYPTO,
    "weak_hash": VulnType.WEAK_CRYPTO,
    "insecure_tls": VulnType.WEAK_CRYPTO,
    "insecure_ssl": VulnType.WEAK_CRYPTO,
    "improper_certificate_validation": VulnType.WEAK_CRYPTO,
    "misconfig": VulnType.MISCONFIG,
    "security_misconfiguration": VulnType.MISCONFIG,
    "permissive_cors": VulnType.MISCONFIG,
    "hardcoded_secret": VulnType.HARDCODED_SECRET,
    "hardcoded_credential": VulnType.HARDCODED_SECRET,
    "hardcoded_credentials": VulnType.HARDCODED_SECRET,
}
"""Explicit label to vulnerability-class mapping."""

_PHRASE_HINTS: tuple[tuple[tuple[str, ...], VulnType], ...] = (
    (("sql", "injection"), VulnType.SQLI),
    (("sqli",), VulnType.SQLI),
    (("formatted", "sql"), VulnType.SQLI),
    (("sql", "query"), VulnType.SQLI),
    (("sequelize", "injection"), VulnType.SQLI),
    (("sql",), VulnType.SQLI),
    (("command", "injection"), VulnType.CMD_INJECTION),
    (("cmd", "injection"), VulnType.CMD_INJECTION),
    (("shell", "true"), VulnType.CMD_INJECTION),
    (("child", "process"), VulnType.CMD_INJECTION),
    (("os", "command"), VulnType.CMD_INJECTION),
    (("command",), VulnType.CMD_INJECTION),
    (("subprocess",), VulnType.CMD_INJECTION),
    (("insecure", "deserialization"), VulnType.DESERIALIZATION),
    (("unsafe", "deserialization"), VulnType.DESERIALIZATION),
    (("pickle",), VulnType.DESERIALIZATION),
    (("yaml", "load"), VulnType.DESERIALIZATION),
    (("code", "exec"), VulnType.CODE_EXEC),
    (("code", "execution"), VulnType.CODE_EXEC),
    (("unsafe", "reflection"), VulnType.CODE_EXEC),
    (("dynamic", "eval"), VulnType.CODE_EXEC),
    (("eval", "detected"), VulnType.CODE_EXEC),
    (("idor",), VulnType.IDOR),
    (("bola",), VulnType.IDOR),
    (("bfla",), VulnType.IDOR),
    (("broken", "access", "control"), VulnType.IDOR),
    (("object", "level", "authorization"), VulnType.IDOR),
    (("missing", "authorization"), VulnType.IDOR),
    (("authentication", "bypass"), VulnType.AUTH_BYPASS),
    (("missing", "authentication"), VulnType.AUTH_BYPASS),
    (("exec", "detected"), VulnType.CODE_EXEC),
    (("code", "injection"), VulnType.CODE_EXEC),
    (("rce",), VulnType.CODE_EXEC),
    (("path", "traversal"), VulnType.PATH_TRAVERSAL),
    (("directory", "traversal"), VulnType.PATH_TRAVERSAL),
    (("path", "join"), VulnType.PATH_TRAVERSAL),
    (("traversal",), VulnType.PATH_TRAVERSAL),
    (("ssrf",), VulnType.SSRF),
    (("request", "forgery"), VulnType.SSRF),
    (("xss",), VulnType.XSS),
    (("cross", "site", "scripting"), VulnType.XSS),
    (("template", "injection"), VulnType.SSTI),
    (("templates", "injection"), VulnType.SSTI),
    (("ssti",), VulnType.SSTI),
    (("xml", "external"), VulnType.XXE),
    (("xxe",), VulnType.XXE),
    (("open", "redirect"), VulnType.OPEN_REDIRECT),
    (("cross", "site", "request", "forgery"), VulnType.CSRF),
    (("csrf",), VulnType.CSRF),
    (("permissive", "cors"), VulnType.MISCONFIG),
    (("weak", "ssl"), VulnType.WEAK_CRYPTO),
    (("insecure", "trust", "manager"), VulnType.WEAK_CRYPTO),
    (("insecure", "hostname", "verifier"), VulnType.WEAK_CRYPTO),
    (("use", "of", "md5"), VulnType.WEAK_CRYPTO),
    (("path",), VulnType.PATH_TRAVERSAL),
)
"""Rule id / message word-sequence to vulnerability-class mapping, most specific first.

Matching is done on **whole word sequences**, never on raw substrings: a naive
substring match on ``rce`` also fires inside ``source`` and turns a hardcoded
credential finding into a code-execution finding.
"""

_CWE_RE = re.compile(r"cwe[-_ ]?(\d+)", re.IGNORECASE)
_SEPARATORS = re.compile(r"[^a-z0-9]+")


def _words(text: str) -> list[str]:
    return [word for word in _SEPARATORS.split(text.lower()) if word]


def _matches_phrase(words: Sequence[str], phrase: Sequence[str]) -> bool:
    size = len(phrase)
    if size == 0 or size > len(words):
        return False
    for index in range(len(words) - size + 1):
        if tuple(words[index : index + size]) == tuple(phrase):
            return True
    return False


def _hint_for(words: Sequence[str]) -> VulnType | None:
    for phrase, member in _PHRASE_HINTS:
        if _matches_phrase(words, phrase):
            return member
    return None


def extract_cwes(*sources: Any) -> list[str]:
    """Collect normalised ``CWE-<n>`` identifiers from arbitrary SARIF property bags.

    Semgrep expresses CWE information in several shapes: ``properties.cwe`` may
    hold integers (``[95]``) or strings (``["CWE-95: ..."]``), and
    ``properties.tags`` embeds the identifier inside a human-readable tag
    (``"CWE-95: Improper Neutralization of ..."``). All of them are accepted.
    """
    found: list[str] = []
    seen: set[str] = set()
    for source in sources:
        for value, numeric_ok in _iter_candidates(source):
            for ident in _cwe_identifiers(value, numeric_ok):
                if ident not in seen:
                    seen.add(ident)
                    found.append(ident)
    return found


def _iter_candidates(source: Any, numeric_ok: bool = False) -> Iterable[tuple[Any, bool]]:
    if source is None:
        return
    if isinstance(source, Mapping):
        for key in ("cwe", "cwes", "tags", "metadata"):
            if key in source:
                yield from _iter_candidates(
                    source[key], numeric_ok=key in ("cwe", "cwes")
                )
        return
    if isinstance(source, (list, tuple, set)):
        for item in source:
            yield from _iter_candidates(item, numeric_ok=numeric_ok)
        return
    yield source, numeric_ok


def _cwe_identifiers(value: Any, numeric_ok: bool) -> Iterable[str]:
    text = str(value)
    if numeric_ok and text.isdigit():
        yield f"CWE-{int(text)}"
        return
    for match in _CWE_RE.finditer(text):
        yield f"CWE-{int(match.group(1))}"


def vuln_type_from_cwes(cwes: Iterable[str]) -> VulnType | None:
    """Return the vulnerability class implied by the given CWE identifiers."""
    for cwe in extract_cwes(list(cwes)):
        mapped = CWE_TO_VULN_TYPE.get(cwe)
        if mapped is not None:
            return mapped
    return None


def normalize_vuln_type(value: str | None) -> str:
    """Map an arbitrary vulnerability label onto the controlled vocabulary.

    Unrecognised labels collapse to :data:`wallfacer.models.VulnType.UNKNOWN`
    so that they can never masquerade as a real class; callers keep the
    original string separately.
    """
    if value is None:
        return VulnType.UNKNOWN.value
    raw = str(value).strip()
    if not raw:
        return VulnType.UNKNOWN.value
    key = _SEPARATORS.sub("_", raw.lower()).strip("_")
    if not key:
        return VulnType.UNKNOWN.value
    direct = _ALIASES.get(key)
    if direct is not None:
        return direct.value
    for member in VulnType:
        if member.value.lower() == key:
            return member.value
    hint = _hint_for(_words(key))
    if hint is not None:
        return hint.value
    return VulnType.UNKNOWN.value


def classify_vuln_type(
    rule_id: str,
    message: str = "",
    cwes: Iterable[str] = (),
    explicit: str | None = None,
) -> tuple[str, str]:
    """Classify a finding into ``(canonical_class, raw_label)``.

    The canonical class is resolved from the strongest available signal (CWE,
    then an explicit producer label, then rule id / message tokens). The raw
    label is the unnormalised input, preserved for auditing.
    """
    raw_label = str(explicit or rule_id or "").strip()
    cwe_list = [str(c).upper() for c in cwes]
    from_cwe = vuln_type_from_cwes(cwe_list)
    if from_cwe is not None:
        return from_cwe.value, raw_label
    if explicit:
        return normalize_vuln_type(explicit), raw_label
    combined = _words(f"{rule_id} {message}")
    hint = _hint_for(combined)
    if hint is not None:
        return hint.value, raw_label
    return VulnType.UNKNOWN.value, raw_label
