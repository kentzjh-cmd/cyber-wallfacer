"""Rule-snapshot-driven WAF shim for the L1 in-process TwinSandbox (S1-3)."""

from __future__ import annotations

import hashlib
import re
import threading
import urllib.parse
from dataclasses import dataclass, field

from wallfacer.graph import GraphStore
from wallfacer.models import NodeType

_SECRULE_RX_RE = re.compile(r'@rx\s+((?:\\.|[^"\\])+)', re.IGNORECASE)
_SECRULE_ID_RE = re.compile(r"\bid\s*:\s*['\"]?(\d+)['\"]?", re.IGNORECASE)
_SECRULE_ACTION_RE = re.compile(r"\b(deny|block|drop|pass|allow)\b", re.IGNORECASE)


@dataclass(frozen=True)
class CompiledWafRule:
    """One deterministic WAF rule evaluated by ``WafRuleShim``."""

    rule_id: str
    pattern: str
    action: str = "deny"
    transforms: tuple[str, ...] = ("url_decode", "lowercase")
    raw: str = ""


@dataclass(frozen=True)
class WafShimDecision:
    """Result of evaluating an incoming HTTP request through ``WafRuleShim``."""

    blocked: bool
    status_code: int
    matched_rule_ids: tuple[str, ...] = ()
    event_id: str = ""
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    mode: str = "block"


def parse_secrule_line(line: str, fallback_id: str) -> CompiledWafRule | None:
    """Parse a ModSecurity/Coraza ``SecRule`` or regex string into a ``CompiledWafRule``."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.lower().startswith("secrule"):
        rx_match = _SECRULE_RX_RE.search(stripped)
        pattern = rx_match.group(1).strip().replace('\\"', '"') if rx_match else ""
        if not pattern:
            return None
        id_match = _SECRULE_ID_RE.search(stripped)
        rule_id = id_match.group(1) if id_match else fallback_id
        action_match = _SECRULE_ACTION_RE.search(stripped)
        action = action_match.group(1).lower() if action_match else "deny"
        return CompiledWafRule(rule_id=rule_id, pattern=pattern, action=action, raw=stripped)
    return CompiledWafRule(rule_id=fallback_id, pattern=stripped, action="deny", raw=stripped)


def _load_rules_from_graph_with_policy(
    store: GraphStore,
    project_id: str,
) -> tuple[list[CompiledWafRule], str, bool]:
    """Extract WAF rules, effective mode, and whether a WAF_POLICY node set mode."""
    rules: list[CompiledWafRule] = []
    mode = "block"
    has_policy = False
    for node in store.list_nodes(project_id):
        if node.node_type == NodeType.WAF_POLICY:
            raw_mode = str(node.attributes.get("mode") or "").strip().lower()
            if raw_mode in ("block", "detect_only", "off", "detect"):
                mode = "detect_only" if raw_mode == "detect" else raw_mode
                has_policy = True
        elif node.node_type == NodeType.WAF_RULE:
            if node.attributes.get("is_enabled") is False:
                continue
            rule_id = str(node.attributes.get("rule_id") or node.node_id)
            pattern = str(node.attributes.get("pattern") or "").strip()
            action = str(node.attributes.get("action") or "deny").strip().lower()
            raw_transforms = node.attributes.get("transforms") or ["url_decode", "lowercase"]
            transforms = (
                tuple(str(t).strip().lower() for t in raw_transforms)
                if isinstance(raw_transforms, (list, tuple))
                else ("url_decode", "lowercase")
            )
            if pattern:
                rules.append(
                    CompiledWafRule(
                        rule_id=rule_id,
                        pattern=pattern,
                        action=action,
                        transforms=transforms,
                        raw=str(node.attributes.get("raw_rule") or pattern),
                    )
                )
    return rules, mode, has_policy


def load_rules_from_graph(store: GraphStore, project_id: str) -> tuple[list[CompiledWafRule], str]:
    """Extract WAF rules and effective mode from the security graph's WAF_POLICY / WAF_RULE nodes."""
    rules, mode, _has_policy = _load_rules_from_graph_with_policy(store, project_id)
    return rules, mode


def _strip_block_comments(text: str) -> str:
    """Replace ``/* ... */`` comments with a single space in linear O(N) time."""
    if "/*" not in text:
        return text
    parts: list[str] = []
    cursor = 0
    length = len(text)
    while cursor < length:
        start = text.find("/*", cursor)
        if start == -1:
            parts.append(text[cursor:])
            break
        end = text.find("*/", start + 2)
        if end == -1:
            parts.append(text[cursor:])
            break
        parts.append(text[cursor:start])
        parts.append(" ")
        cursor = end + 2
    return "".join(parts)


def _apply_transforms(text: str, transforms: tuple[str, ...]) -> str:
    value = text
    for tr in transforms:
        if tr in ("urldecode", "url_decode", "t:urldecode"):
            value = urllib.parse.unquote_plus(value)
        elif tr in ("urldecodeuni", "double_url_decode"):
            value = urllib.parse.unquote_plus(urllib.parse.unquote_plus(value))
        elif tr in ("lowercase", "t:lowercase"):
            value = value.lower()
        elif tr in ("removecomments", "t:removecomments"):
            value = _strip_block_comments(value)
    return value


class WafRuleShim:
    """In-process deterministic WAF shim driven by real rule snapshots + overlay patches."""

    def __init__(
        self,
        rules: list[CompiledWafRule] | None = None,
        *,
        mode: str = "block",
        block_status: int = 403,
        block_marker: str = "twin-waf-blocked",
    ) -> None:
        self._lock = threading.RLock()
        self._base_rules: list[CompiledWafRule] = list(rules or [])
        self._overlay_rules: list[CompiledWafRule] = []
        self._mode = mode if mode in ("block", "detect_only", "off") else "block"
        self._block_status = block_status
        self._block_marker = block_marker

    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    @property
    def rules(self) -> list[CompiledWafRule]:
        with self._lock:
            return [*self._base_rules, *self._overlay_rules]

    def set_rules(self, rules: list[CompiledWafRule], *, mode: str | None = None) -> None:
        """Replace base rule snapshot (used when testing rule-snapshot sensitivity)."""
        with self._lock:
            self._base_rules = list(rules)
            if mode is not None:
                self._mode = mode

    def add_overlay_rules(self, rules: list[CompiledWafRule]) -> None:
        """Attach virtual-patch overlay rules for L1 closure verification."""
        with self._lock:
            self._overlay_rules.extend(rules)

    def clear_overlays(self) -> None:
        """Remove all temporary closure overlay rules."""
        with self._lock:
            self._overlay_rules.clear()

    def evaluate(
        self,
        *,
        method: str,
        path: str,
        query: str,
        headers: dict[str, str],
        body: str,
    ) -> WafShimDecision:
        """Evaluate an HTTP request against the active rule snapshot."""
        with self._lock:
            active_mode = self._mode
            active_rules = [*self._base_rules, *self._overlay_rules]
        if active_mode == "off":
            return WafShimDecision(blocked=False, status_code=200, mode=active_mode)

        surface = f"{method} {path}?{query}\n{body}"
        if headers:
            header_surface = "\n".join(f"{k}: {v}" for k, v in sorted(headers.items()))
            surface = f"{surface}\n{header_surface}"

        matched_ids: list[str] = []
        should_deny = False
        for rule in active_rules:
            transformed = _apply_transforms(surface, rule.transforms)
            try:
                hit = bool(re.search(rule.pattern, transformed, flags=re.IGNORECASE))
            except re.error:
                hit = rule.pattern.lower() in transformed.lower()
            if hit:
                matched_ids.append(rule.rule_id)
                if rule.action in ("deny", "block", "drop"):
                    should_deny = True

        if not matched_ids:
            return WafShimDecision(blocked=False, status_code=200, mode=active_mode)

        digest = hashlib.sha256(f"{path}|{query}|{','.join(matched_ids)}".encode()).hexdigest()[:12]
        event_id = f"twin{digest}"
        if active_mode == "block" and should_deny:
            body_text = (
                f"{self._block_marker} | matched_rules={','.join(matched_ids)} | "
                f"event_id: {event_id}"
            )
            return WafShimDecision(
                blocked=True,
                status_code=self._block_status,
                matched_rule_ids=tuple(dict.fromkeys(matched_ids)),
                event_id=event_id,
                body=body_text,
                headers={
                    "Content-Type": "text/plain",
                    "X-Wallfacer-Twin-Waf": "blocked",
                    "X-Wallfacer-Event-Id": event_id,
                },
                mode=active_mode,
            )

        return WafShimDecision(
            blocked=False,
            status_code=200,
            matched_rule_ids=tuple(dict.fromkeys(matched_ids)),
            event_id=event_id,
            headers={"X-Wallfacer-Twin-Waf": "detect_only"},
            mode=active_mode,
        )


def compile_rule_strings(rule_strings: tuple[str, ...] | list[str]) -> list[CompiledWafRule]:
    """Compile raw rule strings (SecRule or regex) into ``CompiledWafRule`` instances."""
    compiled: list[CompiledWafRule] = []
    for idx, raw in enumerate(rule_strings):
        rule = parse_secrule_line(raw, fallback_id=f"twin-rule-{idx + 1}")
        if rule is not None:
            compiled.append(rule)
    return compiled


def build_waf_shim(
    store: GraphStore | None,
    project_id: str,
    *,
    contract_rules: tuple[str, ...] = (),
    contract_mode: str = "block",
    block_status: int = 403,
    block_marker: str = "twin-waf-blocked",
) -> WafRuleShim:
    """Build a ``WafRuleShim`` combining graph WAF rules and contract rules."""
    rules: list[CompiledWafRule] = []
    mode = contract_mode
    if store is not None:
        graph_rules, graph_mode, has_policy = _load_rules_from_graph_with_policy(store, project_id)
        rules.extend(graph_rules)
        if has_policy:
            mode = graph_mode
    rules.extend(compile_rule_strings(contract_rules))
    return WafRuleShim(
        rules=rules,
        mode=mode,
        block_status=block_status,
        block_marker=block_marker,
    )
