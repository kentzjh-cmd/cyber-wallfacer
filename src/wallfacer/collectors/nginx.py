"""Self-hosted Nginx / reverse-proxy collector emitting P3 routes and P2 host bindings."""

from __future__ import annotations

import ipaddress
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

_UPSTREAM_START_RE = re.compile(r"^\s*upstream\s+([A-Za-z0-9_.\-]+)\s*\{")
_SERVER_START_RE = re.compile(r"^\s*server\s*\{")
_LOCATION_START_RE = re.compile(r"^\s*location\s+(?:[=~*^]+\s+)?(\S+)\s*\{")
_UPSTREAM_SERVER_RE = re.compile(r"^\s*server\s+([^\s;]+)")
_LISTEN_RE = re.compile(r"^\s*listen\s+([^;]+);")
_SERVER_NAME_RE = re.compile(r"^\s*server_name\s+([^;]+);")
_PROXY_PASS_RE = re.compile(r"^\s*proxy_pass\s+([^;\s]+)\s*;")
_REWRITE_RE = re.compile(r"^\s*rewrite\s+\S+\s+(\S+)")
_REGEX_QUANTIFIER_RE = re.compile(r"\{\s*\d+(?:\s*,\s*\d*)?\s*\}")
_NGINX_VAR_BRACE_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
_PUBLIC_PORTS = (80, 443, 8080, 8443)


def _strip_nginx_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _strip_nginx_strings_and_comments(line: str) -> str:
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in line:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if ch == "#" and not in_single and not in_double:
            break
        if not in_single and not in_double:
            out.append(ch)
    cleaned = _NGINX_VAR_BRACE_RE.sub("", "".join(out))
    return _REGEX_QUANTIFIER_RE.sub("", cleaned)


def _scan_block_end(lines: list[str], start_idx: int) -> int:
    depth = 0
    seen_open = False
    for idx in range(start_idx, len(lines)):
        cleaned = _strip_nginx_strings_and_comments(lines[idx])
        depth += cleaned.count("{") - cleaned.count("}")
        if "{" in cleaned:
            seen_open = True
        if seen_open and depth <= 0:
            return idx + 1
    return len(lines)


def _is_loopback_host(host: str) -> bool:
    clean = host.strip().strip("[]").lower()
    if not clean:
        return False
    if clean == "localhost" or clean.startswith("unix:"):
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _parse_listen_directive(listen_arg: str) -> tuple[str, int | None]:
    tokens = listen_arg.strip().split()
    if not tokens:
        return "", None
    token = tokens[0]
    if token.startswith("unix:"):
        return token, None
    if token.isdigit():
        return "", int(token)
    if token.startswith("["):
        if "]:" in token:
            host_part, port_part = token.rsplit("]:", 1)
            return host_part.lstrip("["), (int(port_part) if port_part.isdigit() else None)
        return token.strip("[]"), 80
    if ":" in token:
        host_part, port_part = token.rsplit(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
    return token, 80


def _parse_optional_bool(raw: Any) -> bool | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        return raw.strip().lower() not in ("false", "0", "no", "off", "")
    return bool(raw)


def _is_ip_literal(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _parse_proxy_pass_url(raw_url: str) -> tuple[str, str, str]:
    """Return ``(upstream_pool_or_host, netloc_host_port, rewrite_path)``."""
    trimmed = raw_url.strip()
    if "://" in trimmed:
        _, rest = trimmed.split("://", 1)
    else:
        rest = trimmed
    if "/" in rest:
        netloc, path_part = rest.split("/", 1)
        rewrite_path = "/" + path_part
    else:
        netloc, rewrite_path = rest, ""
    if netloc.startswith("["):
        if "]:" in netloc:
            host_only = netloc.rsplit("]:", 1)[0].lstrip("[")
        else:
            host_only = netloc.strip("[]")
    else:
        host_only = netloc.split(":", 1)[0]
    return host_only, netloc, rewrite_path


class NginxProxyCollector:
    """Read-only collector normalizing self-hosted Nginx/reverse-proxy configurations."""

    layer: ControlLayer = ControlLayer.CLOUD

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        """Verify Nginx proxy configuration file or directory exists."""
        loc = Path(config.location) if config.location else None
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"Nginx proxy config readable at {loc}",
                mode=config.mode,
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"Nginx proxy config not found: {config.location!r}",
            mode=config.mode,
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Parse Nginx ``upstream``/``server``/``location`` blocks into graph nodes and edges."""
        loc = Path(config.location)
        if loc.is_file():
            files = [loc]
        else:
            seen: set[Path] = set()
            files = []
            for p in sorted(list(loc.rglob("*.conf")) + list(loc.rglob("*.nginx"))):
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    files.append(p)

        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []

        opt_service = str(config.options.get("service") or "").strip()
        opt_host_id = str(config.options.get("host_id") or "").strip()
        opt_host = str(config.options.get("host") or opt_host_id).strip()
        opt_scope = str(config.options.get("network_scope") or "").strip()
        opt_waf_id = str(config.options.get("waf_policy_id") or "").strip()
        opt_net_entry = str(config.options.get("network_entry_id") or "").strip()

        parsed_files: list[tuple[list[str], str]] = []
        upstreams: dict[str, list[str]] = {}
        for file_path in files:
            lines = file_path.read_text(encoding="utf-8").splitlines()
            rel_name = (
                file_path.name
                if loc.is_file()
                else file_path.relative_to(loc).as_posix()
            )
            for pool_name, targets in self._parse_upstreams(lines).items():
                upstreams[pool_name] = targets
            parsed_files.append((lines, rel_name))

        for lines, rel_name in parsed_files:
            file_nodes, file_edges = self._parse_servers(
                lines=lines,
                rel_name=rel_name,
                upstreams=upstreams,
                config=config,
                project_id=project_id,
                opt_service=opt_service,
                opt_host_id=opt_host_id,
                opt_host=opt_host,
                opt_scope=opt_scope,
                opt_waf_id=opt_waf_id,
                opt_net_entry=opt_net_entry,
            )
            nodes.extend(file_nodes)
            edges.extend(file_edges)

        return nodes, edges

    @staticmethod
    def _parse_upstreams(lines: list[str]) -> dict[str, list[str]]:
        upstreams: dict[str, list[str]] = {}
        idx = 0
        while idx < len(lines):
            cleaned = _strip_nginx_comment(lines[idx])
            m = _UPSTREAM_START_RE.match(cleaned)
            if not m:
                idx += 1
                continue
            pool_name = m.group(1).strip()
            end_ln = _scan_block_end(lines, idx)
            targets: list[str] = []
            for j in range(idx + 1, end_ln):
                sub = _strip_nginx_comment(lines[j])
                sm = _UPSTREAM_SERVER_RE.match(sub)
                if sm:
                    targets.append(sm.group(1).strip())
            if targets:
                upstreams[pool_name] = targets
            idx = end_ln
        return upstreams

    @staticmethod
    def _parse_servers(
        *,
        lines: list[str],
        rel_name: str,
        upstreams: dict[str, list[str]],
        config: DataSourceConfig,
        project_id: str,
        opt_service: str,
        opt_host_id: str,
        opt_host: str,
        opt_scope: str,
        opt_waf_id: str,
        opt_net_entry: str,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []

        idx = 0
        while idx < len(lines):
            cleaned = _strip_nginx_comment(lines[idx])
            if not _SERVER_START_RE.match(cleaned):
                idx += 1
                continue
            srv_end = _scan_block_end(lines, idx)
            listen_entries: list[tuple[str, int | None]] = []
            listen_ports: list[int] = []
            server_names: list[str] = []

            # Pass 1 within server block for listen/server_name at top depth
            j = idx + 1
            while j < srv_end:
                sub = _strip_nginx_comment(lines[j])
                if _LOCATION_START_RE.match(sub):
                    j = _scan_block_end(lines, j)
                    continue
                lm = _LISTEN_RE.match(sub)
                if lm:
                    bind_host, port = _parse_listen_directive(lm.group(1))
                    listen_entries.append((bind_host, port))
                    if port is not None and port not in listen_ports:
                        listen_ports.append(port)
                snm = _SERVER_NAME_RE.match(sub)
                if snm:
                    server_names.extend(
                        tok for tok in snm.group(1).split() if tok and tok != "_"
                    )
                j += 1

            explicit_public = _parse_optional_bool(config.options.get("public"))
            if explicit_public is not None:
                is_public = explicit_public
            elif not listen_entries:
                is_public = True
            else:
                external_entries = [
                    (h, p) for h, p in listen_entries if not _is_loopback_host(h)
                ]
                is_public = bool(external_entries) and any(
                    p in _PUBLIC_PORTS for _, p in external_entries
                )

            explicit_waf_enabled = _parse_optional_bool(config.options.get("waf_enabled"))
            if explicit_waf_enabled is not None:
                waf_enabled: bool | None = explicit_waf_enabled
            elif opt_waf_id:
                waf_enabled = True
            else:
                waf_enabled = None

            # Pass 2 within server block for location blocks (supporting nested locations)
            loc_nodes, loc_edges = NginxProxyCollector._parse_location_range(
                lines=lines,
                start=idx + 1,
                end=srv_end,
                rel_name=rel_name,
                upstreams=upstreams,
                config=config,
                project_id=project_id,
                listen_ports=listen_ports,
                server_names=server_names,
                is_public=is_public,
                waf_enabled=waf_enabled,
                opt_service=opt_service,
                opt_host_id=opt_host_id,
                opt_host=opt_host,
                opt_scope=opt_scope,
                opt_waf_id=opt_waf_id,
                opt_net_entry=opt_net_entry,
            )
            nodes.extend(loc_nodes)
            edges.extend(loc_edges)

            idx = srv_end

        return nodes, edges

    @staticmethod
    def _parse_location_range(
        *,
        lines: list[str],
        start: int,
        end: int,
        rel_name: str,
        upstreams: dict[str, list[str]],
        config: DataSourceConfig,
        project_id: str,
        listen_ports: list[int],
        server_names: list[str],
        is_public: bool,
        waf_enabled: bool | None,
        opt_service: str,
        opt_host_id: str,
        opt_host: str,
        opt_scope: str,
        opt_waf_id: str,
        opt_net_entry: str,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        j = start
        while j < end:
            sub = _strip_nginx_comment(lines[j])
            loc_m = _LOCATION_START_RE.match(sub)
            if not loc_m:
                j += 1
                continue
            prefix = loc_m.group(1).strip()
            loc_start_ln = j + 1
            loc_end = _scan_block_end(lines, j)

            proxy_pass_raw = ""
            rewrite_target = ""
            # Handle single-line location blocks, e.g. `location /api { proxy_pass http://app:8000; }`
            if "{" in sub:
                inline_body = sub.split("{", 1)[1]
                if loc_end == j + 1 and "}" in inline_body:
                    inline_body = inline_body.rsplit("}", 1)[0]
                for stmt in inline_body.split(";"):
                    stmt_clean = stmt.strip()
                    if not stmt_clean:
                        continue
                    stmt_with_semi = stmt_clean + ";"
                    pm = _PROXY_PASS_RE.match(stmt_with_semi)
                    if pm and not proxy_pass_raw:
                        proxy_pass_raw = pm.group(1).strip()
                    rm = _REWRITE_RE.match(stmt_with_semi)
                    if rm and not rewrite_target:
                        rewrite_target = rm.group(1).strip()
            k = j + 1
            while k < loc_end:
                loc_line = _strip_nginx_comment(lines[k])
                if _LOCATION_START_RE.match(loc_line):
                    child_end = _scan_block_end(lines, k)
                    child_nodes, child_edges = NginxProxyCollector._parse_location_range(
                        lines=lines,
                        start=k,
                        end=min(child_end, loc_end),
                        rel_name=rel_name,
                        upstreams=upstreams,
                        config=config,
                        project_id=project_id,
                        listen_ports=listen_ports,
                        server_names=server_names,
                        is_public=is_public,
                        waf_enabled=waf_enabled,
                        opt_service=opt_service,
                        opt_host_id=opt_host_id,
                        opt_host=opt_host,
                        opt_scope=opt_scope,
                        opt_waf_id=opt_waf_id,
                        opt_net_entry=opt_net_entry,
                    )
                    nodes.extend(child_nodes)
                    edges.extend(child_edges)
                    k = max(child_end, k + 1)
                    continue
                pm = _PROXY_PASS_RE.match(loc_line)
                if pm and not proxy_pass_raw:
                    proxy_pass_raw = pm.group(1).strip()
                rm = _REWRITE_RE.match(loc_line)
                if rm and not rewrite_target:
                    rewrite_target = rm.group(1).strip()
                k += 1

            if proxy_pass_raw:
                pool_host, netloc, pp_rewrite = _parse_proxy_pass_url(proxy_pass_raw)
                targets = list(upstreams.get(pool_host, [netloc]))
                effective_rewrite = rewrite_target or pp_rewrite
                inferred_svc = opt_service or (
                    pool_host
                    if pool_host and not _is_ip_literal(pool_host) and not _is_loopback_host(pool_host)
                    else ""
                )
                ing_id = f"ing:nginx:{rel_name}:{loc_start_ln}:{prefix}"
                attrs: dict[str, Any] = {
                    "deployment_kind": "self_hosted_proxy",
                    "proxy_engine": "nginx",
                    "provider": config.provider or "nginx",
                    "path_prefix": prefix,
                    "rewrite_target": effective_rewrite,
                    "upstream_targets": targets,
                    "listen_ports": list(listen_ports),
                    "server_names": list(server_names),
                    "service": inferred_svc,
                    "host": opt_host,
                    "host_id": opt_host_id,
                    "network_scope": opt_scope,
                    "waf_policy_id": opt_waf_id,
                    "waf_enabled": waf_enabled,
                    "public": is_public,
                    "file": rel_name,
                    "line": loc_start_ln,
                }
                nodes.append(
                    SecurityNode(
                        node_id=ing_id,
                        node_type=NodeType.INGRESS_ROUTE,
                        layer=ControlLayer.CLOUD,
                        name=f"nginx {prefix}",
                        attributes=attrs,
                        project_id=project_id,
                    )
                )
                ev = Evidence(
                    source="nginx-proxy",
                    location=f"{rel_name}:{loc_start_ln}",
                    summary=(
                        f"Nginx location '{prefix}' proxies to {targets}"
                        + (f" (rewrite={effective_rewrite})" if effective_rewrite else "")
                    ),
                )
                if opt_host_id:
                    edges.append(
                        SecurityEdge(
                            source_id=ing_id,
                            target_id=opt_host_id,
                            relation=RelationType.DEPLOYED_ON,
                            evidence=(ev,),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
                if opt_net_entry:
                    edges.append(
                        SecurityEdge(
                            source_id=opt_net_entry,
                            target_id=ing_id,
                            relation=RelationType.EXPOSED_TO,
                            evidence=(ev,),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
            j = loc_end

        return nodes, edges


__all__ = ["NginxProxyCollector"]
