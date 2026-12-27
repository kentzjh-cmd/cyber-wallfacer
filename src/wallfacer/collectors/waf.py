"""WAF control-plane and Coraza/ModSecurity SecRule collector."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
from wallfacer.models import (
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)

_SECRULE_ENGINE_RE = re.compile(r"^\s*SecRuleEngine\s+(On|DetectionOnly|Off)\b", re.IGNORECASE)
_SECRULE_RE = re.compile(
    r'^\s*SecRule\s+(?P<vars>\S+)\s+"(?P<op>(?:\\.|[^"\\])*)"(?:\s+"(?P<actions>(?:\\.|[^"\\])*)")?',
    re.IGNORECASE,
)
_RULE_ID_RE = re.compile(r"\bid\s*:\s*(\d+)")
_MSG_RE = re.compile(r"\bmsg\s*:\s*'((?:\\.|[^'\\])*)'")
_TAG_RE = re.compile(r"\btag\s*:\s*'((?:\\.|[^'\\])*)'")
_TRANSFORM_RE = re.compile(r"\bt\s*:\s*([A-Za-z0-9_]+)")
_ACTION_QUOTED_META_RE = re.compile(r"\b(?:msg|tag|logdata|ctl|setenv)\s*:\s*(?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")", re.IGNORECASE)


def _join_continued_lines(text: str) -> list[tuple[int, str]]:
    logical_lines: list[tuple[int, str]] = []
    buffer = ""
    start_line = 1
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.rstrip()
        if not buffer:
            if stripped.lstrip().startswith("#"):
                continue
            start_line = lineno
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
        else:
            buffer += stripped
            logical_lines.append((start_line, buffer.strip()))
            buffer = ""
    if buffer:
        logical_lines.append((start_line, buffer.strip()))
    return logical_lines


def _extract_action_mode(actions: str) -> str:
    cleaned = _ACTION_QUOTED_META_RE.sub("", actions).lower()
    for token in ("deny", "drop", "block", "pass", "allow"):
        if re.search(rf"\b{token}\b", cleaned):
            return token
    return "log"


def _rule_file_slug(path: Path) -> str:
    """Return a stable, file scoped fragment for a rule file identifier.

    Rule files that carry no explicit rule id (the chained continuation of a
    rule, for example) are identified by their line number, which is only
    unique inside one file. The slug keeps such identifiers unique across the
    files of a snapshot.
    """
    parts = [part for part in path.parts[-2:]]
    slug = "-".join(re.sub(r"[^A-Za-z0-9_.-]+", "-", part) for part in parts)
    return slug or "rule"


def _declares_include(path: Path) -> bool:
    """Return whether a rule file includes other rule files."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return False
    return any(line.strip().lower().startswith("include") for line in text.splitlines())


class WafCollector:
    """Read-only collector for Coraza/ModSecurity ``SecRule`` files and JSON WAF policies."""

    layer: ControlLayer = ControlLayer.WAF

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        """Verify WAF rule/policy snapshot path exists."""
        loc = Path(config.location) if config.location else None
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"WAF rules/policies readable at {loc}",
                mode=config.mode,
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"WAF snapshot not found: {config.location!r}",
            mode=config.mode,
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Parse WAF policies and rules into ``WAF_POLICY`` and ``WAF_RULE`` nodes.

        A SecRule snapshot is normally a *set* of files (the main ModSecurity
        configuration, the rule set it includes and the virtual patches), all
        of them belonging to one policy. They are therefore aggregated into a
        single policy node whose enforcement mode is the effective
        ``SecRuleEngine`` directive of the snapshot and whose rule count is
        the number of rules the snapshot really carries.
        """
        loc = Path(config.location)
        files = (
            [loc]
            if loc.is_file()
            else sorted(
                list(loc.rglob("*.conf"))
                + list(loc.rglob("*.rules"))
                + list(loc.rglob("*.json"))
            )
        )
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        secrule_files: list[Path] = []

        for file_path in files:
            if file_path.suffix == ".json":
                n, e = self._parse_json_policy(file_path, config, project_id)
                nodes.extend(n)
                edges.extend(e)
            else:
                secrule_files.append(file_path)

        if secrule_files:
            policy_nodes, rule_nodes, policy_edges = self._parse_secrule_policy(
                secrule_files,
                config,
                project_id,
            )
            nodes.extend(policy_nodes)
            nodes.extend(rule_nodes)
            edges.extend(policy_edges)
        return nodes, edges

    def _parse_secrule_file(
        self,
        path: Path,
        config: DataSourceConfig,
        project_id: str,
        policy_id: str,
    ) -> tuple[str | None, list[SecurityNode], list[SecurityEdge]]:
        """Parse one SecRule file into its rules and the engine mode it declares.

        The returned mode is ``None`` when the file does not declare a
        ``SecRuleEngine`` directive, so that the caller can tell an explicit
        directive apart from the default.
        """
        text = path.read_text(encoding="utf-8")
        mode: str | None = None

        rule_nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []

        for lineno, line in _join_continued_lines(text):
            if not line or line.startswith("#"):
                continue
            eng_match = _SECRULE_ENGINE_RE.match(line)
            if eng_match:
                raw_mode = eng_match.group(1).lower()
                mode = {
                    "on": "block",
                    "detectiononly": "detection_only",
                    "off": "off",
                }[raw_mode]
                continue

            rule_match = _SECRULE_RE.match(line)
            if not rule_match:
                continue
            vars_expr = rule_match.group("vars")
            op_expr = rule_match.group("op")
            actions = rule_match.group("actions") or ""
            id_match = _RULE_ID_RE.search(actions)
            rule_id = id_match.group(1) if id_match else f"line-{lineno}"
            msg_match = _MSG_RE.search(actions)
            msg = msg_match.group(1) if msg_match else f"SecRule {rule_id}"
            tags = _TAG_RE.findall(actions)
            transforms = _TRANSFORM_RE.findall(actions)
            action = _extract_action_mode(actions)

            rule_node_id = (
                f"waf-rule:{rule_id}"
                if id_match
                else f"waf-rule:{_rule_file_slug(path)}-line-{lineno}"
            )
            rule_nodes.append(
                SecurityNode(
                    node_id=rule_node_id,
                    node_type=NodeType.WAF_RULE,
                    layer=ControlLayer.WAF,
                    name=f"SecRule {rule_id}: {msg}",
                    attributes={
                        "rule_id": rule_id,
                        "variables": vars_expr,
                        "operator": op_expr,
                        "action": action,
                        "transforms": transforms,
                        "tags": tags,
                        "msg": msg,
                        "file": str(path),
                        "line": lineno,
                    },
                    project_id=project_id,
                )
            )
            edges.append(
                SecurityEdge(
                    source_id=policy_id,
                    target_id=rule_node_id,
                    relation=RelationType.HAS_RULE,
                    evidence=(
                        Evidence(
                            source="waf-secrule",
                            location=f"{path.name}:{lineno}",
                            summary=f"Rule {rule_id} ({action}) transforms={transforms} tags={tags}",
                        ),
                    ),
                    origin=EdgeOrigin.DETERMINISTIC,
                    confidence=1.0,
                    project_id=project_id,
                )
            )

        return mode, rule_nodes, edges

    def _parse_secrule_policy(
        self,
        files: list[Path],
        config: DataSourceConfig,
        project_id: str,
    ) -> tuple[list[SecurityNode], list[SecurityNode], list[SecurityEdge]]:
        """Aggregate the SecRule files of one source into a single policy node.

        The effective enforcement mode is the ``SecRuleEngine`` directive of
        the snapshot: the directive of the configuration file that includes the
        other rule files wins, because that is the file the WAF actually
        loads. Without an explicit directive the policy is treated as
        blocking, which is the ModSecurity default.
        """
        policy_id = str(config.options.get("policy_id") or f"waf-{files[0].stem}")
        service = str(config.options.get("service") or "")
        scope_path = str(config.options.get("scope_path") or "/")

        rule_nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        directives: list[tuple[Path, str]] = []
        includers: list[Path] = []

        for path in files:
            mode, file_rules, file_edges = self._parse_secrule_file(
                path,
                config,
                project_id,
                policy_id,
            )
            rule_nodes.extend(file_rules)
            edges.extend(file_edges)
            if mode is not None:
                directives.append((path, mode))
            if _declares_include(path):
                includers.append(path)

        if not rule_nodes and not directives:
            return [], [], []

        effective_mode = "block"
        if directives:
            preferred = [item for item in directives if item[0] in includers]
            effective_mode = (preferred or directives)[-1][1]

        policy_attrs: dict[str, Any] = {
            "policy_id": policy_id,
            "mode": effective_mode,
            "service": service,
            "scope_path": scope_path,
            "rule_count": len(rule_nodes),
        }
        if config.options.get("network_scope"):
            policy_attrs["network_scope"] = str(config.options["network_scope"])
        policy_node = SecurityNode(
            node_id=policy_id,
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name=f"WAF Policy ({policy_id})",
            attributes=policy_attrs,
            project_id=project_id,
        )
        return [policy_node], rule_nodes, edges

    def _parse_json_policy(
        self,
        path: Path,
        config: DataSourceConfig,
        project_id: str,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        policy_id = str(data.get("policy_id") or config.options.get("policy_id") or f"waf-{path.stem}")
        raw_attrs = data.get("attributes")
        extra_attrs = dict(raw_attrs) if isinstance(raw_attrs, dict) else {}
        mode_val = str(data.get("mode", "block"))
        if extra_attrs.get("is_enabled") is False:
            mode_val = "off"
        attrs: dict[str, Any] = {
            **extra_attrs,
            "policy_id": policy_id,
            "mode": mode_val,
            "service": str(data.get("service") or config.options.get("service") or ""),
            "scope_path": str(data.get("scope_path") or "/"),
        }
        if config.options.get("network_scope") and not attrs.get("network_scope"):
            attrs["network_scope"] = str(config.options["network_scope"])
        policy_node = SecurityNode(
            node_id=policy_id,
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name=str(data.get("name") or policy_id),
            attributes=attrs,
            project_id=project_id,
        )
        nodes = [policy_node]
        edges: list[SecurityEdge] = []
        for idx, rule in enumerate(data.get("rules", []), start=1):
            rule_id = str(rule.get("rule_id") or f"json-rule-{idx}")
            rule_node_id = f"waf-rule:{rule_id}"
            nodes.append(
                SecurityNode(
                    node_id=rule_node_id,
                    node_type=NodeType.WAF_RULE,
                    layer=ControlLayer.WAF,
                    name=str(rule.get("msg") or f"WAF Rule {rule_id}"),
                    attributes=dict(rule),
                    project_id=project_id,
                )
            )
            edges.append(
                SecurityEdge(
                    source_id=policy_id,
                    target_id=rule_node_id,
                    relation=RelationType.HAS_RULE,
                    evidence=(
                        Evidence(
                            source="waf-json",
                            location=f"{path.name}#rules[{idx - 1}]",
                            summary=f"Policy {policy_id} contains rule {rule_id}",
                        ),
                    ),
                    origin=EdgeOrigin.DETERMINISTIC,
                    confidence=1.0,
                    project_id=project_id,
                )
            )
        return nodes, edges


__all__ = ["WafCollector"]
