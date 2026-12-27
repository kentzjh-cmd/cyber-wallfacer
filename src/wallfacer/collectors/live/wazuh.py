"""Read-only Wazuh manager adapter producing EDR layer snapshots.

The Wazuh 4.x server API is exposed on port 55000 and authenticates with a
short-lived JWT:

    POST /security/user/authenticate {"username": ..., "password": ...}

Only ``GET`` requests plus that single login call are issued, so the running
manager is never mutated. Alerts are read from the Wazuh indexer
(``wazuh-alerts-*``) when an indexer is reachable.

The exporter maps the manager state onto the snapshot contract consumed by
:class:`wallfacer.collectors.edr.EdrCollector`:

* ``agents``   -> one ``EDR_AGENT`` node per registered host,
* ``policies`` -> one ``EDR_POLICY`` node per agent group, whose
  ``policy_mode`` is ``block`` when the group runs an enforcing active
  response (e.g. ``firewall-drop``) and ``detect_only`` otherwise.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.observability import get_logger

if TYPE_CHECKING:
    from wallfacer.sandbox.edr_plane import EdrAlertObservation

_logger = get_logger(__name__)
_STDLIB_URLOPEN = urllib.request.urlopen
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_MAX_ERROR_BYTES = 65536
_MAX_PAGINATION_PAGES = 50


def _read_bounded(response: Any, max_bytes: int) -> bytes:
    """Read up to ``max_bytes`` from an HTTP response, supporting no-arg test doubles."""
    try:
        raw = response.read(max_bytes + 1)
    except TypeError:
        raw = response.read()
    if len(raw) > max_bytes:
        raise ValueError(f"Wazuh API response exceeded {max_bytes} byte limit")
    return bytes(raw)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _safe_host_label(parsed: urllib.parse.SplitResult) -> str:
    host = parsed.hostname or ""
    if parsed.port is not None:
        return f"{host}:{parsed.port}"
    return host

# Wazuh agent connection status (4.x exposes a string, not the legacy 0-3 code).
AGENT_STATUS_MAP: dict[str, str] = {
    "active": "online",
    "pending": "pending",
    "never_connected": "never_connected",
    "disconnected": "offline",
}

# Active response commands that actually enforce a block on the endpoint.
ENFORCING_AR_COMMANDS = frozenset(
    {"firewall-drop", "firewall-block", "host-deny", "iptables-block"}
)

# Curated mapping of well-known Wazuh rule ids to Cyber Kill Chain tactics.
# Only rules whose Wazuh description is unambiguous are listed.
WAZUH_RULE_TACTICS: dict[str, str] = {
    "5712": "execution",       # Attempt to execute command
    "5710": "execution",       # Command injection attempt
    "5501": "persistence",     # File integrity monitoring changed
    "31163": "initial_access", # SQL injection attempt detected by the integrator
    "31151": "discovery",      # Web server scanner activity
    "2935": "credential_access",  # SSHD brute force attempt
    "2502": "privilege_escalation",  # Privilege escalation attempt
}

# Wazuh monitoring module -> covered tactics (module level coverage).
MODULE_TACTICS: dict[str, tuple[str, ...]] = {
    "syscheck": ("persistence",),
    "rootcheck": ("privilege_escalation", "defense_evasion"),
    "sca": ("impact",),
}


@dataclass
class WazuhClient:
    """Minimal read-only client for the Wazuh manager server API."""

    base_url: str
    username: str = "wazuh-wui"
    password: str = field(default="", repr=False)
    timeout: int = 30
    verify_tls: bool = True
    ca_bundle: str = ""
    token: str | None = field(default=None, init=False, repr=False)

    def _ssl_context(self) -> ssl.SSLContext:
        if self.ca_bundle:
            ca_path = Path(self.ca_bundle)
            if not ca_path.is_file():
                raise FileNotFoundError(f"CA bundle not found: {ca_path}")
            return ssl.create_default_context(cafile=str(ca_path))
        if self.verify_tls:
            return ssl.create_default_context()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        token: str | None = None,
        basic_auth: bool = False,
    ) -> dict[str, Any]:
        """Perform one read-only API call (``GET`` or login ``POST``) and return decoded JSON."""
        upper_method = method.strip().upper()
        norm_path = path.lstrip("/").split("?", 1)[0]
        if upper_method != "GET" and not (
            upper_method == "POST" and norm_path == "security/user/authenticate"
        ):
            raise PermissionError(
                f"WazuhClient is strictly read-only; refused {upper_method} {norm_path!r}"
            )
        parsed_base = urllib.parse.urlsplit(self.base_url.strip())
        if (
            parsed_base.scheme.lower() not in ("http", "https")
            or not parsed_base.hostname
            or parsed_base.query
            or parsed_base.fragment
            or parsed_base.username is not None
            or parsed_base.password is not None
        ):
            raise ValueError(
                f"Wazuh base_url must be a clean http/https origin without query, fragment, or userinfo, got {self.base_url!r}"
            )
        url = f"{self.base_url.rstrip('/')}/{path.lstrip('/')}"
        parsed_url = urllib.parse.urlsplit(url)
        if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.hostname:
            raise ValueError(f"Wazuh URL must use http or https scheme with host, got {url!r}")
        if upper_method == "POST" and not parsed_url.path.rstrip("/").endswith(
            "/security/user/authenticate"
        ):
            raise PermissionError(
                f"WazuhClient is strictly read-only; refused POST to resolved path {parsed_url.path!r}"
            )
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(url, data=data, method=upper_method)  # noqa: S310
        request.add_header("Content-Type", "application/json")
        request.add_header("Accept", "application/json")
        if basic_auth:
            raw = f"{self.username}:{self.password}".encode()
            request.add_header("Authorization", "Basic " + base64.b64encode(raw).decode("ascii"))
        else:
            auth_token = token if token is not None else self.token
            if auth_token:
                request.add_header("Authorization", f"Bearer {auth_token}")
        ssl_ctx = self._ssl_context()
        host_label = _safe_host_label(parsed_url)
        try:
            if urllib.request.urlopen is not _STDLIB_URLOPEN:
                with urllib.request.urlopen(  # noqa: S310
                    request, timeout=self.timeout, context=ssl_ctx
                ) as response:
                    payload = _read_bounded(response, _MAX_RESPONSE_BYTES).decode("utf-8", "replace")
            else:
                opener = urllib.request.build_opener(
                    _NoRedirectHandler(),
                    urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=ssl_ctx),
                )
                with opener.open(request, timeout=self.timeout) as response:
                    payload = _read_bounded(response, _MAX_RESPONSE_BYTES).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            _logger.warning(
                "Wazuh API HTTP error",
                extra={
                    "event": "collectors.wazuh.http_error",
                    "fields": {
                        "host": host_label,
                        "path": parsed_url.path,
                        "status": exc.code,
                    },
                },
            )
            try:
                payload = _read_bounded(exc, _MAX_ERROR_BYTES).decode("utf-8", "replace")
            except Exception:
                payload = ""
            finally:
                with contextlib.suppress(Exception):
                    exc.close()
            try:
                decoded = json.loads(payload)
            except json.JSONDecodeError:
                return {"err": f"http_{exc.code}", "msg": payload[:400]}
            if not isinstance(decoded, dict):
                return {"err": f"http_{exc.code}", "msg": payload[:400]}
            decoded.setdefault("err", f"http_{exc.code}")
            return dict(decoded)
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            reason = str(exc.reason) if isinstance(exc, urllib.error.URLError) else str(exc)
            _logger.warning(
                "Wazuh API unreachable",
                extra={
                    "event": "collectors.wazuh.unreachable",
                    "fields": {
                        "host": host_label,
                        "path": parsed_url.path,
                        "reason": reason,
                    },
                },
            )
            return {"err": "unreachable", "msg": reason}
        except ValueError as exc:
            _logger.warning(
                "Wazuh API response too large",
                extra={
                    "event": "collectors.wazuh.response_too_large",
                    "fields": {"host": host_label, "path": parsed_url.path, "error": str(exc)},
                },
            )
            return {"err": "response_too_large", "msg": str(exc)}
        try:
            decoded = json.loads(payload)
        except json.JSONDecodeError:
            _logger.warning(
                "Wazuh API returned invalid JSON",
                extra={
                    "event": "collectors.wazuh.invalid_json",
                    "fields": {"host": host_label, "path": parsed_url.path},
                },
            )
            return {"err": "invalid_json", "msg": payload[:400]}
        return decoded if isinstance(decoded, dict) else {"err": "invalid_json"}

    def login(self) -> str:
        """Authenticate against the manager API and cache the bearer token.

        The 4.x API authenticates the login call with HTTP Basic credentials
        and returns a JWT under ``data.token``.
        """
        response = self.request(
            "POST",
            "security/user/authenticate",
            basic_auth=True,
        )
        data = response.get("data")
        token = ""
        if isinstance(data, dict):
            token = str(data.get("token") or data.get("jwt") or "")
        elif isinstance(data, str):
            token = data
        if not token:
            raise RuntimeError(
                f"Wazuh authentication failed: err={response.get('err')} msg={response.get('msg')}"
            )
        self.token = token
        return token

    def ensure_token(self) -> str:
        """Return a cached token, authenticating when needed."""
        return self.token if self.token else self.login()

    def get_data(self, path: str) -> dict[str, Any]:
        """GET an endpoint and return its ``data`` object, raising on API/transport errors."""
        response = self.request("GET", path, token=self.ensure_token())
        err = response.get("err")
        error_code = response.get("error")
        if err or (isinstance(error_code, int) and error_code != 0):
            raise RuntimeError(
                f"Wazuh API error on {path}: err={err or error_code} "
                f"msg={response.get('msg') or response.get('detail') or ''}"
            )
        data = response.get("data")
        return data if isinstance(data, dict) else {}

    def list_agents(self, limit: int = 500) -> list[dict[str, Any]]:
        """Return every agent registered with the manager, paginating via ``offset``."""
        page_size = max(1, int(limit))
        collected: list[dict[str, Any]] = []
        offset = 0
        for _ in range(_MAX_PAGINATION_PAGES):
            query = f"agents?limit={page_size}" if offset == 0 else f"agents?limit={page_size}&offset={offset}"
            data = self.get_data(query)
            items = data.get("affected_items")
            if not isinstance(items, list) or not items:
                break
            page_dicts = [item for item in items if isinstance(item, dict)]
            collected.extend(page_dicts)
            total = data.get("total_affected_items")
            if isinstance(total, int) and total >= 0 and len(collected) >= total:
                break
            if len(items) < page_size:
                break
            offset += len(items)
        return collected

    def agent_config(self, agent_id: str, component: str, configuration: str) -> dict[str, Any]:
        """Return one section of an agent configuration.

        The 4.x API only exposes three-segment paths
        (``/agents/{id}/config/{component}/{configuration}``) and rejects
        unknown component/configuration pairs with error 1128. The payload is
        keyed by the configuration name (``data["client"]``,
        ``data["active-response"]``, ``data["syscheck"]``, ...).
        """
        encoded_id = urllib.parse.quote(str(agent_id), safe="")
        data = self.get_data(f"agents/{encoded_id}/config/{component}/{configuration}")
        section = data.get(configuration)
        if isinstance(section, dict):
            return section
        # Some responses nest the section one level deeper.
        for value in data.values():
            if isinstance(value, dict) and configuration in value:
                inner = value[configuration]
                if isinstance(inner, dict):
                    return inner
        return {}

    def agent_config_bundle(self, agent_id: str) -> dict[str, Any]:
        """Return the monitoring-relevant sections of an agent configuration.

        Every fetch is best effort: a section that the agent does not use (or
        that the API refuses) is simply absent from the result.
        """
        bundle: dict[str, Any] = {}
        wanted = (
            ("agent", "client"),
            ("syscheck", "syscheck"),
            ("syscheck", "rootcheck"),
            ("com", "active-response"),
            ("analysis", "rules"),
        )
        for component, configuration in wanted:
            try:
                section = self.agent_config(agent_id, component, configuration)
            except RuntimeError:
                section = {}
            if section:
                bundle[configuration] = section
        return bundle

    def enabled_rules(self, limit: int = 500) -> list[str]:
        """Return the ids of the rules enabled in the manager ruleset.

        Paginates with ``offset`` so rule sets larger than a single page
        (e.g. Wazuh default rulesets with thousands of rules including IDs >= 2502)
        are collected completely.
        """
        page_size = max(1, int(limit))
        rule_ids: list[str] = []
        seen: set[str] = set()
        offset = 0
        for _ in range(_MAX_PAGINATION_PAGES):
            query = (
                f"rules?status=enabled&limit={page_size}"
                if offset == 0
                else f"rules?status=enabled&limit={page_size}&offset={offset}"
            )
            data = self.get_data(query)
            items = data.get("affected_items")
            if not isinstance(items, list) or not items:
                break
            for item in items:
                if isinstance(item, dict) and item.get("id"):
                    rid = str(item["id"])
                    if rid not in seen:
                        seen.add(rid)
                        rule_ids.append(rid)
            total = data.get("total_affected_items")
            if isinstance(total, int) and total >= 0 and offset + len(items) >= total:
                break
            if len(items) < page_size:
                break
            offset += len(items)
        return rule_ids

    def agent_groups(self) -> list[str]:
        """Return the ids of the agent groups defined on the manager."""
        data = self.get_data("groups?limit=200")
        items = data.get("affected_items")
        if not isinstance(items, list):
            return []
        return [str(item.get("id")) for item in items if isinstance(item, dict) and item.get("id")]


def _config_sections(config: dict[str, Any]) -> dict[str, Any]:
    """Return the agent configuration keyed by section name."""
    sections: dict[str, Any] = {}
    for key, value in config.items():
        name = str(key).lower()
        if name in {"syscheck", "rootcheck", "sca", "active-response", "ruleset", "localfile"}:
            sections[name] = value
    return sections


def _module_enabled(config: dict[str, Any], name: str) -> bool:
    """Return whether a monitoring module is enabled in an agent config."""
    value = config.get(name)
    if value is None:
        return False
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                if str(item.get("disabled", "no")).lower() in {"no", "false", "0"}:
                    return True
            else:
                return True
        return False
    if isinstance(value, dict):
        return str(value.get("disabled", "no")).lower() in {"no", "false", "0"}
    return True


def _enforcing_active_response(config: dict[str, Any]) -> bool:
    """Return whether the agent is allowed to enforce an active-response block.

    The agent side (``com`` component) exposes execd ``<active-response>``
    entries. An entry must be enabled (``disabled`` is ``no``/``false``/``0``)
    and, when a ``command``/``commands`` field is present, at least one
    configured command must belong to :data:`ENFORCING_AR_COMMANDS`.
    """
    section = config.get("active-response")
    if isinstance(section, dict):
        entries = [section]
    elif isinstance(section, list):
        entries = [item for item in section if isinstance(item, dict)]
    else:
        return False

    for entry in entries:
        if str(entry.get("disabled", "yes")).strip().lower() not in {"no", "false", "0"}:
            continue
        raw_cmds = entry.get("command") if "command" in entry else entry.get("commands")
        if raw_cmds is None:
            return False
        if isinstance(raw_cmds, str):
            cmd_list = [part.strip().lower() for part in raw_cmds.split(",") if part.strip()]
        elif isinstance(raw_cmds, (list, tuple, set)):
            cmd_list = [str(item).strip().lower() for item in raw_cmds if str(item).strip()]
        else:
            cmd_list = []
        if any(cmd in ENFORCING_AR_COMMANDS for cmd in cmd_list):
            return True
    return False


def _covered_tactics(config: dict[str, Any], rule_ids: list[str]) -> list[str]:
    """Derive covered tactics from enabled modules and enabled rule ids."""
    tactics: list[str] = []
    for module, module_tactics in MODULE_TACTICS.items():
        if _module_enabled(config, module):
            for tactic in module_tactics:
                if tactic not in tactics:
                    tactics.append(tactic)
    for rule_id in rule_ids:
        rule_tactic = WAZUH_RULE_TACTICS.get(rule_id)
        if rule_tactic and rule_tactic not in tactics:
            tactics.append(rule_tactic)
    return sorted(tactics)


@dataclass
class WazuhSnapshotExporter:
    """Export the live Wazuh manager state into EDR collector snapshots."""

    client: WazuhClient
    out_dir: Path

    def export(self) -> list[Path]:
        """Write the EDR snapshot and return the written paths."""
        out_dir = Path(self.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        _logger.info(
            "Starting Wazuh snapshot export",
            extra={
                "event": "collectors.wazuh.export_start",
                "fields": {"out_dir": str(out_dir)},
            },
        )

        agents_raw = self.client.list_agents()
        enabled_rules = self.client.enabled_rules()
        policies: dict[str, dict[str, Any]] = {}
        agents: list[dict[str, Any]] = []
        parsed_agents: list[tuple[dict[str, Any], str, bool, list[str]]] = []
        group_modes: dict[str, set[bool]] = {}

        for raw in agents_raw:
            agent_id = str(raw.get("id", ""))
            if not agent_id:
                continue
            name = str(raw.get("name") or f"wazuh-agent-{agent_id}")
            if name == "wazuh.manager" or raw.get("type") == "server":
                continue
            status = AGENT_STATUS_MAP.get(str(raw.get("status") or ""), "unknown")
            group = raw.get("group")
            if isinstance(group, list):
                group = str(group[0]) if group else "default"
            group = str(group or "default")
            config = self.client.agent_config_bundle(agent_id)
            tactics = _covered_tactics(config, enabled_rules)
            enforcing = _enforcing_active_response(config)

            group_modes.setdefault(group, set()).add(enforcing)
            agent_record: dict[str, Any] = {
                "agent_id": f"wazuh-agent-{agent_id}",
                "name": name,
                "agent_status": status,
                "host": str(raw.get("ip") or ""),
                "service": group,
                "cluster": str(raw.get("node_name") or ""),
                "version": str(raw.get("version") or ""),
                "policy_id": f"edr-wazuh-{group}",
                "policy_mode": "block" if enforcing else "detect_only",
                "wazuh_agent_id": agent_id,
                "wazuh_status": str(raw.get("status") or ""),
                "wazuh_status_code": raw.get("status_code"),
                "covered_tactics": tactics,
                "active_response_enforcing": enforcing,
                "last_keep_alive": str(raw.get("lastKeepAlive") or ""),
                "enabled_rule_count": len(enabled_rules),
            }
            parsed_agents.append((agent_record, group, enforcing, tactics))

        for agent_record, group, enforcing, tactics in parsed_agents:
            mixed_group = len(group_modes.get(group, set())) > 1
            if mixed_group and not enforcing:
                policy_id = f"edr-wazuh-{group}:detect_only"
                policy_mode = "detect_only"
                policy_name = f"Wazuh detect-only policy for group {group}"
            else:
                policy_id = f"edr-wazuh-{group}"
                policy_mode = "block" if enforcing else "detect_only"
                policy_name = f"Wazuh policy for group {group}"

            agent_record["policy_id"] = policy_id
            policy = policies.get(policy_id)
            if policy is None:
                policy = {
                    "policy_id": policy_id,
                    "name": policy_name,
                    "policy_mode": policy_mode,
                    "covered_tactics": [],
                    "provider": "wazuh",
                }
                policies[policy_id] = policy
            for tactic in tactics:
                if tactic not in policy["covered_tactics"]:
                    policy["covered_tactics"].append(tactic)
            agents.append(agent_record)

        for policy in policies.values():
            policy["covered_tactics"] = sorted(policy["covered_tactics"])

        snapshot = {
            "provider": "wazuh",
            "policies": list(policies.values()),
            "agents": agents,
        }
        path = out_dir / "wazuh-edr.json"
        path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
        _logger.info(
            "Completed Wazuh snapshot export",
            extra={
                "event": "collectors.wazuh.export_complete",
                "fields": {
                    "agents": len(agents),
                    "policies": len(policies),
                    "enabled_rules": len(enabled_rules),
                },
            },
        )
        return [path]


@dataclass
class WazuhIndexerClient:
    """Minimal read-only client for querying ``wazuh-alerts-*`` in Wazuh Indexer."""

    base_url: str
    username: str = "admin"
    password: str = field(default="", repr=False)
    timeout: int = 15
    verify_tls: bool = True
    ca_bundle: str = ""

    def _ssl_context(self) -> ssl.SSLContext:
        if self.ca_bundle:
            ca_path = Path(self.ca_bundle)
            if not ca_path.is_file():
                raise FileNotFoundError(f"CA bundle not found: {ca_path}")
            return ssl.create_default_context(cafile=str(ca_path))
        if self.verify_tls:
            return ssl.create_default_context()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    @staticmethod
    def _to_iso_utc(value: datetime | str) -> str:
        if isinstance(value, datetime):
            dt = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
            return dt.isoformat()
        raw = str(value).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()

    def query_alerts(
        self,
        window_start: datetime | str,
        window_end: datetime | str,
        *,
        agent_id: str = "",
        host: str = "",
        agent_name: str = "",
        limit: int = 25,
    ) -> EdrAlertObservation:
        """Issue a read-only ``_search`` query on ``wazuh-alerts-*`` over the time window."""
        from wallfacer.sandbox.edr_plane import EdrAlertObservation, EdrAlertRecord

        start_iso = self._to_iso_utc(window_start)
        end_iso = self._to_iso_utc(window_end)
        must_filters: list[dict[str, Any]] = [
            {"range": {"@timestamp": {"gte": start_iso, "lte": end_iso}}}
        ]
        if agent_id:
            short_id = agent_id.removeprefix("wazuh-agent-")
            must_filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"agent.id": short_id}},
                            {"term": {"agent.id": agent_id}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        if host:
            must_filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"agent.ip": host}},
                            {"term": {"agent.name": host}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        if agent_name:
            must_filters.append({"term": {"agent.name": agent_name}})

        search_body = {
            "size": max(1, min(int(limit), 100)),
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": must_filters}},
        }
        parsed_base = urllib.parse.urlsplit(self.base_url.strip())
        if (
            parsed_base.scheme.lower() not in ("http", "https")
            or not parsed_base.hostname
            or parsed_base.query
            or parsed_base.fragment
            or parsed_base.username is not None
            or parsed_base.password is not None
        ):
            return EdrAlertObservation(
                window_start=start_iso,
                window_end=end_iso,
                alerts_found=0,
                enforced=False,
                source="live-wazuh-indexer",
                query_error=f"Invalid Wazuh Indexer base_url {self.base_url!r}",
                summary="Wazuh indexer query skipped: invalid base_url",
            )
        url = f"{self.base_url.rstrip('/')}/wazuh-alerts-*/_search"
        parsed_url = urllib.parse.urlsplit(url)
        if (
            parsed_url.scheme.lower() not in ("http", "https")
            or not parsed_url.hostname
            or not parsed_url.path.rstrip("/").endswith("/wazuh-alerts-*/_search")
        ):
            return EdrAlertObservation(
                window_start=start_iso,
                window_end=end_iso,
                alerts_found=0,
                enforced=False,
                source="live-wazuh-indexer",
                query_error=f"Invalid Wazuh Indexer URL {url!r}",
                summary="Wazuh indexer query skipped: invalid URL",
            )

        data = json.dumps(search_body).encode("utf-8")
        request = urllib.request.Request(url, data=data, method="POST")  # noqa: S310
        request.add_header("Content-Type", "application/json")
        request.add_header("Accept", "application/json")
        if self.username or self.password:
            raw = f"{self.username}:{self.password}".encode()
            request.add_header(
                "Authorization",
                "Basic " + base64.b64encode(raw).decode("ascii"),
            )

        try:
            ssl_ctx = self._ssl_context()
            if urllib.request.urlopen is not _STDLIB_URLOPEN:
                with urllib.request.urlopen(  # noqa: S310
                    request, timeout=self.timeout, context=ssl_ctx
                ) as response:
                    payload = _read_bounded(response, _MAX_RESPONSE_BYTES).decode("utf-8", "replace")
            else:
                opener = urllib.request.build_opener(
                    _NoRedirectHandler(),
                    urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=ssl_ctx),
                )
                with opener.open(request, timeout=self.timeout) as response:
                    payload = _read_bounded(response, _MAX_RESPONSE_BYTES).decode("utf-8", "replace")
            decoded = json.loads(payload)
        except (urllib.error.HTTPError, urllib.error.URLError, OSError, json.JSONDecodeError, ValueError) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                with contextlib.suppress(Exception):
                    exc.close()
            host_label = _safe_host_label(parsed_url)
            _logger.warning(
                "Wazuh indexer alert query failed",
                extra={
                    "event": "collectors.wazuh.indexer_error",
                    "fields": {"host": host_label, "reason": str(exc)[:200]},
                },
            )
            return EdrAlertObservation(
                window_start=start_iso,
                window_end=end_iso,
                alerts_found=0,
                enforced=False,
                source="live-wazuh-indexer",
                query_error=f"{type(exc).__name__}: {str(exc)[:180]}",
                summary=f"Wazuh indexer query failed ({type(exc).__name__})",
            )

        raw_hits = decoded.get("hits") if isinstance(decoded, dict) else None
        hits = raw_hits.get("hits", []) if isinstance(raw_hits, dict) else []
        if not isinstance(hits, list):
            hits = []

        records: list[EdrAlertRecord] = []
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            src = hit.get("_source")
            if not isinstance(src, dict):
                continue
            raw_rule = src.get("rule")
            rule_obj: dict[str, Any] = raw_rule if isinstance(raw_rule, dict) else {}
            raw_agent = src.get("agent")
            agent_obj: dict[str, Any] = raw_agent if isinstance(raw_agent, dict) else {}
            raw_mitre = rule_obj.get("mitre")
            mitre_obj: dict[str, Any] = raw_mitre if isinstance(raw_mitre, dict) else {}
            groups = rule_obj.get("groups")
            group_list = [str(g).lower() for g in groups] if isinstance(groups, list) else []
            raw_data = src.get("data")
            data_obj: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
            raw_decoder = src.get("decoder")
            decoder_obj: dict[str, Any] = raw_decoder if isinstance(raw_decoder, dict) else {}
            enforced = (
                "active_response" in group_list
                or bool(data_obj.get("active_response"))
                or str(decoder_obj.get("name") or "").lower() == "ar"
            )
            raw_tactics = mitre_obj.get("tactic")
            tactics = (
                [str(t).strip() for t in raw_tactics if str(t).strip()]
                if isinstance(raw_tactics, list)
                else []
            )
            rule_id = str(rule_obj.get("id") or "")
            mapped = WAZUH_RULE_TACTICS.get(rule_id)
            if mapped and mapped not in tactics:
                tactics.append(mapped)
            records.append(
                EdrAlertRecord(
                    alert_id=str(hit.get("_id") or ""),
                    timestamp=str(src.get("@timestamp") or start_iso),
                    agent_id=str(agent_obj.get("id") or ""),
                    host=str(agent_obj.get("ip") or agent_obj.get("name") or ""),
                    rule_id=rule_id,
                    rule_level=int(rule_obj.get("level") or 0),
                    description=str(rule_obj.get("description") or ""),
                    tactics=tuple(sorted(dict.fromkeys(tactics))),
                    enforced=enforced,
                    source="live-wazuh-indexer",
                )
            )

        rule_ids = tuple(dict.fromkeys(r.rule_id for r in records if r.rule_id))
        any_enforced = any(r.enforced for r in records)
        return EdrAlertObservation(
            window_start=start_iso,
            window_end=end_iso,
            alerts_found=len(records),
            enforced=any_enforced,
            matched_rule_ids=rule_ids,
            alerts=tuple(records),
            source="live-wazuh-indexer",
            summary=f"{len(records)} alert(s) found in Wazuh Indexer (rules={list(rule_ids)})",
        )


__all__ = [
    "AGENT_STATUS_MAP",
    "ENFORCING_AR_COMMANDS",
    "MODULE_TACTICS",
    "WAZUH_RULE_TACTICS",
    "WazuhClient",
    "WazuhIndexerClient",
    "WazuhSnapshotExporter",
]
