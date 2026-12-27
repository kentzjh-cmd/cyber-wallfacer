"""Declarative sandbox verification environment templates.

A *verification environment* describes everything the Wallfacer needs to
build a real, runnable verification target: the target workload itself, the
control-plane components (WAF, EDR, graph) that guard it, and the network the
whole thing lives on.

Templates are plain documents. They are resolved in three steps:

1. **Locate** the document - either a shared template of the repository
   template library (``templates/``) or a complete description the project
   ships itself (``environment.yaml`` next to the workspace manifest).
2. **Override** - dotted-path patches are merged into the document so a
   project can reuse a template without editing it.
3. **Validate** - the resolved document is checked against the structural
   rules of the schema before anything is built from it.

The module is dependency free: documents are parsed with PyYAML when it is
installed and with the repository's own YAML subset parser otherwise.
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any

from wallfacer._yaml_fallback import load_yaml_or_json
from wallfacer.models import LabEnvironmentRef

TEMPLATE_API_VERSION = "wallfacer.dev/v1"
TEMPLATE_KIND = "VerificationEnvironment"

#: Component kinds the builder knows how to realise.
COMPONENT_KINDS = frozenset({"graph", "waf", "edr", "proxy", "service"})

#: Target kinds the builder knows how to realise.
TARGET_KINDS = frozenset({"kvm", "container"})

#: Runtime kinds the in-target provisioning script knows how to set up.
RUNTIME_KINDS = frozenset({"node", "python", "static", "none"})

_MAX_PORT = 65535

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_SAFE_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")
_SAFE_VERSION_RE = re.compile(r"^v?[0-9A-Za-z][0-9A-Za-z._-]*$")
_SAFE_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_COMMIT_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
_SHELL_META_CHARS = frozenset("'\"$`\\;\n\r\t|&<>")
_DISALLOWED_HOST_MOUNT_PREFIXES = (
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/usr",
    "/var",
)
_DISALLOWED_HOST_MOUNT_SEGMENTS = frozenset({".ssh", ".aws", ".gnupg", ".env", ".env.local"})


class TemplateError(ValueError):
    """Raised when a verification environment template cannot be resolved."""


def _parse_document(text: str) -> Any:
    """Parse a YAML or JSON template document."""
    try:
        import yaml

        loaded = yaml.safe_load(text)
    except ImportError:
        loaded = load_yaml_or_json(text)
    if loaded is None:
        return {}
    return loaded


def read_document(path: Path) -> dict[str, Any]:
    """Read and parse a template document from disk."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TemplateError(f"cannot read template document {path}: {exc}") from exc
    loaded = _parse_document(text)
    if not isinstance(loaded, dict):
        raise TemplateError(f"template document {path} must deserialize to a mapping")
    return loaded


def package_template_dir() -> Path:
    """Return the directory holding the templates shipped with the package."""
    return Path(__file__).resolve().parent / "assets" / "templates"


def repository_root() -> Path:
    """Return the repository root when running from a source checkout."""
    return Path(__file__).resolve().parents[3]


def _candidate_paths(raw: str, workspace_dir: Path) -> list[Path]:
    """Return the ordered lookup candidates for a template reference.

    Relative references are confined to each lookup root so ``..`` segments
    cannot escape the workspace, repository, or packaged template directory.
    """
    path = Path(raw).expanduser()
    if path.is_absolute():
        return [path]
    roots = [workspace_dir, repository_root(), package_template_dir().parent]
    confined: list[Path] = []
    for root in roots:
        resolved_root = root.resolve()
        candidate = (resolved_root / path).resolve()
        if candidate.is_relative_to(resolved_root):
            confined.append(candidate)
    return confined


def locate_document(ref: LabEnvironmentRef, workspace_dir: Path) -> Path:
    """Locate the template document referenced by ``ref``.

    Raises:
        TemplateError: If neither a template nor a project document is
            referenced, or if the referenced document does not exist.
    """
    if ref.file:
        for candidate in _candidate_paths(ref.file, workspace_dir):
            if candidate.is_file():
                return candidate
        raise TemplateError(
            f"verification environment document {ref.file!r} not found "
            f"(looked in {workspace_dir} and the repository root)"
        )
    if ref.template:
        for candidate in _candidate_paths(ref.template, workspace_dir):
            if candidate.is_file():
                return candidate
        raise TemplateError(
            f"verification environment template {ref.template!r} not found "
            f"(looked in {workspace_dir}, the repository root and the built-in assets)"
        )
    raise TemplateError(
        "verification.environment must reference either 'template' or 'file'"
    )


def _descend_into_list(items: list[Any], segment: str) -> int | None:
    """Return the index of the list item whose ``id`` equals ``segment``."""
    for index, item in enumerate(items):
        if isinstance(item, dict) and str(item.get("id", "")) == segment:
            return index
    return None


def apply_overrides(document: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    """Apply dotted-path overrides to a template document.

    A path segment that matches the ``id`` of a list item descends into that
    item, so a component can be patched by its identifier instead of by its
    position::

        components.wazuh.env.WAZUH_MANAGER_API_PORT: "55010"

    Args:
        document: The document to patch (not modified in place).
        overrides: Mapping of dotted paths to replacement values.

    Returns:
        A patched copy of the document.
    """
    result: dict[str, Any] = json.loads(json.dumps(document))
    for raw_path, value in overrides.items():
        parts = [part for part in str(raw_path).split(".") if part]
        if not parts:
            continue
        cursor: Any = result
        for part in parts[:-1]:
            if isinstance(cursor, list):
                index = _descend_into_list(cursor, part)
                if index is None:
                    index = int(part) if part.isdigit() else -1
                    if not 0 <= index < len(cursor):
                        raise TemplateError(f"override path {raw_path!r} does not resolve")
                cursor = cursor[index]
                continue
            if not isinstance(cursor, dict):
                raise TemplateError(f"override path {raw_path!r} does not resolve")
            if part not in cursor or not isinstance(cursor[part], (dict, list)):
                cursor[part] = {}
            cursor = cursor[part]
        last = parts[-1]
        if isinstance(cursor, list):
            index = _descend_into_list(cursor, last)
            if index is None:
                index = int(last) if last.isdigit() else -1
                if not 0 <= index < len(cursor):
                    raise TemplateError(f"override path {raw_path!r} does not resolve")
            cursor[index] = value
        elif isinstance(cursor, dict):
            cursor[last] = value
        else:
            raise TemplateError(f"override path {raw_path!r} does not resolve")
    return result


def _as_int(value: Any, field: str, errors: list[str]) -> int | None:
    if isinstance(value, bool):
        errors.append(f"{field} must be an integer, got {value!r}")
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        errors.append(f"{field} must be an integer, got {value!r}")
        return None


def _check_port(value: Any, field: str, errors: list[str]) -> None:
    port = _as_int(value, field, errors)
    if port is not None and not 1 <= port <= _MAX_PORT:
        errors.append(f"{field} must be within 1..{_MAX_PORT}, got {port}")


def _has_newline(value: str) -> bool:
    return "\n" in value or "\r" in value


def _check_no_newlines(value: Any, field: str, errors: list[str]) -> str:
    text = str(value)
    if _has_newline(text):
        errors.append(f"{field} must not contain newline characters")
    return text


def _check_safe_name(value: Any, field: str, errors: list[str], *, required: bool = True) -> None:
    text = "" if value is None else str(value)
    if not text:
        if required:
            errors.append(f"{field} is required")
        return
    if ".." in text or "/" in text or "\\" in text or not _SAFE_NAME_RE.match(text):
        errors.append(
            f"{field} must match ^[A-Za-z0-9][A-Za-z0-9._-]*$ without path separators or '..', got {text!r}"
        )


def _check_url(
    value: Any,
    field: str,
    errors: list[str],
    *,
    schemes: tuple[str, ...] = ("http", "https"),
) -> None:
    text = str(value or "")
    if not text:
        return
    if text.startswith("-") or any(ch.isspace() or ch in _SHELL_META_CHARS for ch in text):
        errors.append(f"{field} contains unsafe whitespace or shell characters: {text!r}")
        return
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme.lower() not in schemes or not parsed.hostname:
        errors.append(f"{field} must be a valid {'/'.join(schemes)} URL, got {text!r}")


def _check_private_ipv4(value: Any, field: str, errors: list[str]) -> str | None:
    text = "" if value is None else str(value)
    if not text:
        return None
    if any(ch.isspace() or ch == "," for ch in text):
        errors.append(f"{field} must be a valid private IPv4 address, got {text!r}")
        return None
    try:
        addr = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        errors.append(f"{field} must be a valid IPv4 address, got {text!r}")
        return None
    if (
        addr.is_unspecified
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or str(addr) in {"169.254.169.254", "100.100.100.200"}
        or not addr.is_private
    ):
        errors.append(f"{field} must be a non-unspecified private/loopback IPv4 address, got {text!r}")
        return None
    return str(addr)


def _check_private_cidr(value: Any, field: str, errors: list[str]) -> None:
    text = "" if value is None else str(value)
    if not text:
        return
    if any(ch.isspace() or ch == "," for ch in text):
        errors.append(f"{field} must be a valid private IPv4 CIDR, got {text!r}")
        return
    try:
        net = ipaddress.IPv4Network(text, strict=False)
    except ipaddress.NetmaskValueError:
        errors.append(f"{field} must be a valid IPv4 CIDR, got {text!r}")
        return
    if (
        net.network_address.is_unspecified
        or net.is_link_local
        or net.is_multicast
        or net.is_reserved
        or not net.is_private
    ):
        errors.append(f"{field} must be a private IPv4 CIDR, got {text!r}")


def _check_env_map(env: Any, field: str, errors: list[str]) -> None:
    if env is None:
        return
    if not isinstance(env, dict):
        errors.append(f"{field} must be a mapping")
        return
    for raw_k, raw_v in env.items():
        key = str(raw_k)
        if not _SAFE_ENV_KEY_RE.match(key):
            errors.append(f"{field} key {key!r} must be a valid shell identifier")
        val = "" if raw_v is None else str(raw_v)
        if _has_newline(val):
            errors.append(f"{field}[{key!r}] must not contain newline characters")


def _validate_container_volume(entry: Any, index: int, errors: list[str]) -> None:
    if not isinstance(entry, str) or not entry.strip():
        errors.append(f"spec.target.container.volumes[{index}] must be a non-empty string")
        return
    if _has_newline(entry):
        errors.append(f"spec.target.container.volumes[{index}] must not contain newlines")
        return
    if "docker.sock" in entry:
        errors.append(f"spec.target.container.volumes[{index}] must not mount docker.sock")
        return
    parts = entry.split(":")
    if len(parts) < 2 or len(parts) > 3:
        errors.append(
            f"spec.target.container.volumes[{index}] must have format 'source:target[:mode]', got {entry!r}"
        )
        return
    source, _dest = parts[0], parts[1]
    mode = parts[2] if len(parts) == 3 else ""
    if source.startswith(".") or ".." in source:
        errors.append(
            f"spec.target.container.volumes[{index}] must not use relative or '..' host paths: {entry!r}"
        )
        return
    if source.startswith("/"):
        import posixpath

        collapsed = re.sub(r"^/+", "/", posixpath.normpath(source))
        normalized = collapsed.rstrip("/") or "/"
        is_system = any(
            normalized == prefix or (prefix != "/" and normalized.startswith(prefix + "/"))
            for prefix in _DISALLOWED_HOST_MOUNT_PREFIXES
        )
        has_secret_segment = any(
            seg in _DISALLOWED_HOST_MOUNT_SEGMENTS or seg.startswith(".env.")
            for seg in normalized.split("/")
            if seg
        )
        if is_system or has_secret_segment or mode != "ro":
            errors.append(
                f"spec.target.container.volumes[{index}] host bind mount must be non-system and ':ro': {entry!r}"
            )
    elif not _SAFE_NAME_RE.match(source):
        errors.append(
            f"spec.target.container.volumes[{index}] named volume source {source!r} is invalid"
        )


def _parse_publish(entry: Any) -> tuple[str, int, int] | None:
    """Parse a publish rule into ``(host_ip, host_port, container_port)``.

    Both the string form (``"127.0.0.1:18080:3000"``) and the mapping form
    (``{host: 127.0.0.1, host_port: 18080, container_port: 3000}``) are
    accepted. ``None`` is returned when the rule cannot be understood.
    """
    if isinstance(entry, dict):
        host_ip = str(entry.get("host", "127.0.0.1"))
        host_port = entry.get("host_port")
        container_port = entry.get("container_port")
        if host_port is None or container_port is None:
            return None
        try:
            return host_ip, int(host_port), int(container_port)
        except (TypeError, ValueError):
            return None
    raw = str(entry).strip()
    if raw.startswith("[") and "]:" in raw:
        host_part, rest = raw.split("]:", 1)
        host_ip = host_part + "]"
        rest_parts = rest.split(":")
        if len(rest_parts) != 2:
            return None
        host_port, container_port = rest_parts
    else:
        parts = [part for part in raw.split(":") if part]
        if len(parts) == 2:
            host_ip, host_port, container_port = "127.0.0.1", parts[0], parts[1]
        elif len(parts) == 3:
            host_ip, host_port, container_port = parts
        else:
            return None
    try:
        return host_ip, int(host_port), int(container_port)
    except ValueError:
        return None


def _validate_kvm_target(target: dict[str, Any], errors: list[str]) -> None:
    """Validate the parts of a target that only a KVM guest needs."""
    net = target.get("network")
    if net is not None:
        if not isinstance(net, dict):
            errors.append("spec.target.network must be a mapping")
        else:
            if net.get("gateway"):
                _check_private_ipv4(net.get("gateway"), "spec.target.network.gateway", errors)
            if net.get("ip"):
                _check_private_ipv4(net.get("ip"), "spec.target.network.ip", errors)
            if net.get("subnet"):
                _check_private_cidr(net.get("subnet"), "spec.target.network.subnet", errors)
    ssh = target.get("ssh")
    if not isinstance(ssh, dict):
        errors.append("spec.target.ssh must be a mapping")
    else:
        _check_port(ssh.get("port"), "spec.target.ssh.port", errors)
        _check_safe_name(ssh.get("user"), "spec.target.ssh.user", errors)
    service = target.get("service")
    if not isinstance(service, dict):
        errors.append("spec.target.service must be a mapping")
    else:
        _check_safe_name(service.get("unit"), "spec.target.service.unit", errors)
        _check_safe_name(service.get("user"), "spec.target.service.user", errors)
        working_dir = str(service.get("working_dir", ""))
        if not working_dir:
            errors.append("spec.target.service.working_dir is required")
        else:
            _check_no_newlines(working_dir, "spec.target.service.working_dir", errors)
            if not working_dir.startswith("/") or ".." in working_dir.split("/"):
                errors.append(
                    f"spec.target.service.working_dir must be an absolute normalized path, got {working_dir!r}"
                )
        if service.get("description") is not None:
            _check_no_newlines(service.get("description"), "spec.target.service.description", errors)


def _validate_container_target(
    target: dict[str, Any], spec: dict[str, Any], errors: list[str]
) -> None:
    """Validate the container specific part of a target.

    The published host ports are the only door into the lab, so they may only
    bind the loopback interface or the docker bridge gateway of the lab
    network - never a LAN address.
    """
    container = target.get("container")
    if container is None:
        return
    if not isinstance(container, dict):
        errors.append("spec.target.container must be a mapping")
        return

    raw_gateway = str((spec.get("network") or {}).get("gateway", ""))
    allowed = {"127.0.0.1"}
    if raw_gateway:
        try:
            gw_addr = ipaddress.IPv4Address(raw_gateway)
        except ipaddress.AddressValueError:
            gw_addr = None
        if gw_addr is not None and gw_addr.is_private and not gw_addr.is_unspecified:
            allowed.add(str(gw_addr))

    publish = container.get("publish") or []
    if not isinstance(publish, list):
        errors.append("spec.target.container.publish must be a list")
        publish = []
    for index, entry in enumerate(publish):
        parsed = _parse_publish(entry)
        if parsed is None:
            errors.append(
                f"spec.target.container.publish[{index}] must look like "
                "'host_ip:host_port:container_port'"
            )
            continue
        host_ip, host_port, container_port = parsed
        if host_ip not in allowed:
            errors.append(
                f"spec.target.container.publish[{index}] may only bind 127.0.0.1 or the "
                f"lab gateway {raw_gateway!r}, got {host_ip!r}"
            )
        _check_port(host_port, f"spec.target.container.publish[{index}] host port", errors)
        _check_port(container_port, f"spec.target.container.publish[{index}] container port", errors)

    volumes = container.get("volumes")
    if volumes is not None:
        if not isinstance(volumes, list):
            errors.append("spec.target.container.volumes must be a list")
        else:
            for idx, vol in enumerate(volumes):
                _validate_container_volume(vol, idx, errors)
    env = container.get("env")
    _check_env_map(env, "spec.target.container.env", errors)
    command = container.get("command")
    if command is not None and not isinstance(command, list):
        errors.append("spec.target.container.command must be a list")
    if "workdir" in container:
        workdir = str(container.get("workdir", ""))
        if not workdir:
            errors.append("spec.target.container.workdir must not be empty")
        else:
            _check_no_newlines(workdir, "spec.target.container.workdir", errors)
    if container.get("network") is not None:
        _check_safe_name(container.get("network"), "spec.target.container.network", errors, required=False)

    ssh = target.get("ssh")
    if ssh is not None:
        if not isinstance(ssh, dict):
            errors.append("spec.target.ssh must be a mapping")
        else:
            _check_port(ssh.get("port"), "spec.target.ssh.port", errors)
            _check_safe_name(ssh.get("user"), "spec.target.ssh.user", errors)


def validate_document(document: dict[str, Any]) -> list[str]:
    """Validate a resolved verification environment document.

    Returns:
        A list of human readable problems; empty when the document is valid.
    """
    errors: list[str] = []
    if str(document.get("kind", "")) != TEMPLATE_KIND:
        errors.append(f"kind must be {TEMPLATE_KIND!r}, got {document.get('kind')!r}")
    api_version = str(document.get("apiVersion", ""))
    if api_version and api_version != TEMPLATE_API_VERSION:
        errors.append(f"unsupported apiVersion {api_version!r}")
    spec = document.get("spec")
    if not isinstance(spec, dict):
        errors.append("spec must be a mapping")
        return errors

    spec_network = spec.get("network")
    if spec_network is not None:
        if not isinstance(spec_network, dict):
            errors.append("spec.network must be a mapping")
        else:
            if spec_network.get("name") is not None:
                _check_safe_name(spec_network.get("name"), "spec.network.name", errors, required=False)
            if spec_network.get("gateway"):
                _check_private_ipv4(spec_network.get("gateway"), "spec.network.gateway", errors)
            if spec_network.get("subnet"):
                _check_private_cidr(spec_network.get("subnet"), "spec.network.subnet", errors)

    components = spec.get("components", [])
    if not isinstance(components, list):
        errors.append("spec.components must be a list")
        components = []
    seen: set[str] = set()
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            errors.append(f"spec.components[{index}] must be a mapping")
            continue
        component_id = str(component.get("id", ""))
        _check_safe_name(component_id, f"spec.components[{index}].id", errors)
        if component_id:
            if component_id in seen:
                errors.append(f"duplicate component id {component_id!r}")
            else:
                seen.add(component_id)
        kind = str(component.get("kind", ""))
        if kind not in COMPONENT_KINDS:
            errors.append(
                f"spec.components[{index}].kind must be one of "
                f"{sorted(COMPONENT_KINDS)}, got {kind!r}"
            )
        if component.get("api_base_url"):
            _check_url(component.get("api_base_url"), f"spec.components[{index}].api_base_url", errors)
        compose = component.get("compose")
        if isinstance(compose, dict):
            compose_file = str(compose.get("file", ""))
            if not compose_file:
                errors.append(f"spec.components[{index}].compose.file is required")
            else:
                _check_no_newlines(compose_file, f"spec.components[{index}].compose.file", errors)
            if compose.get("project"):
                _check_safe_name(compose.get("project"), f"spec.components[{index}].compose.project", errors, required=False)
            comp_env = compose.get("env")
            _check_env_map(comp_env, f"spec.components[{index}].compose.env", errors)
            if isinstance(comp_env, dict) and comp_env.get("LAB_NETWORK_GATEWAY"):
                _check_private_ipv4(
                    comp_env.get("LAB_NETWORK_GATEWAY"),
                    f"spec.components[{index}].compose.env.LAB_NETWORK_GATEWAY",
                    errors,
                )
            for net_idx, net_name in enumerate(compose.get("networks") or []):
                _check_safe_name(
                    net_name, f"spec.components[{index}].compose.networks[{net_idx}]", errors
                )
        elif not component.get("external"):
            errors.append(
                f"spec.components[{index}] needs either a compose file or 'external: true'"
            )

    target = spec.get("target")
    if not isinstance(target, dict):
        errors.append("spec.target must be a mapping")
        return errors
    target_kind = str(target.get("kind", ""))
    if target_kind not in TARGET_KINDS:
        errors.append(
            f"spec.target.kind must be one of {sorted(TARGET_KINDS)}, got {target_kind!r}"
        )
    _check_safe_name(target.get("name"), "spec.target.name", errors)
    hostname = target.get("hostname")
    if hostname is not None and str(hostname):
        host_text = _check_no_newlines(hostname, "spec.target.hostname", errors)
        if not _SAFE_HOSTNAME_RE.match(host_text):
            errors.append(f"spec.target.hostname must be a valid hostname, got {host_text!r}")

    packages = target.get("packages")
    if packages is not None:
        if not isinstance(packages, list):
            errors.append("spec.target.packages must be a list")
        else:
            for pkg_idx, pkg in enumerate(packages):
                pkg_text = str(pkg)
                if not _SAFE_PKG_RE.match(pkg_text):
                    errors.append(
                        f"spec.target.packages[{pkg_idx}] must be a valid package name, got {pkg_text!r}"
                    )

    image = target.get("image")
    if not isinstance(image, dict) or not str(image.get("url", "")):
        errors.append("spec.target.image.url is required")
    else:
        img_url = str(image.get("url", ""))
        if target_kind == "kvm":
            _check_url(img_url, "spec.target.image.url", errors, schemes=("http", "https"))
        elif img_url.startswith("-") or any(ch.isspace() or ch in _SHELL_META_CHARS for ch in img_url):
            errors.append(f"spec.target.image.url contains invalid characters: {img_url!r}")

    app = target.get("app")
    if not isinstance(app, dict):
        errors.append("spec.target.app must be a mapping")
    else:
        _check_port(app.get("port"), "spec.target.app.port", errors)
        _check_port(app.get("host_port"), "spec.target.app.host_port", errors)

    runtime = target.get("runtime")
    if not isinstance(runtime, dict):
        errors.append("spec.target.runtime must be a mapping")
    else:
        runtime_kind = str(runtime.get("kind", ""))
        if runtime_kind not in RUNTIME_KINDS:
            errors.append(
                f"spec.target.runtime.kind must be one of {sorted(RUNTIME_KINDS)}, "
                f"got {runtime_kind!r}"
            )
        version = str(runtime.get("version", ""))
        if runtime_kind == "node" and not version:
            errors.append("spec.target.runtime.version is required for the node runtime")
        elif version and not _SAFE_VERSION_RE.match(version):
            errors.append(f"spec.target.runtime.version contains invalid characters: {version!r}")
        if runtime.get("mirror"):
            _check_url(runtime.get("mirror"), "spec.target.runtime.mirror", errors)
        if runtime.get("registry"):
            _check_url(runtime.get("registry"), "spec.target.runtime.registry", errors)
        if runtime.get("start") is not None:
            _check_no_newlines(runtime.get("start"), "spec.target.runtime.start", errors)
        _check_env_map(runtime.get("env"), "spec.target.runtime.env", errors)
        secret_env = runtime.get("secret_env")
        if secret_env is not None:
            if not isinstance(secret_env, dict):
                errors.append("spec.target.runtime.secret_env must be a mapping")
            else:
                for env_name, secret_key in secret_env.items():
                    field_path = f"spec.target.runtime.secret_env.{env_name}"
                    if not _SAFE_ENV_KEY_RE.match(str(env_name)):
                        errors.append(
                            f"{field_path} must be a valid environment variable name"
                        )
                    if not _SAFE_ENV_KEY_RE.match(str(secret_key)):
                        errors.append(
                            f"{field_path} must name the secret variable that holds the value"
                        )

    health = target.get("health")
    if not isinstance(health, dict) or not str(health.get("path", "")):
        errors.append("spec.target.health.path is required")
    else:
        health_path = str(health.get("path", ""))
        _check_no_newlines(health_path, "spec.target.health.path", errors)
        if (
            not health_path.startswith("/")
            or health_path.startswith("//")
            or "@" in health_path
            or "://" in health_path
            or any(ch.isspace() for ch in health_path)
        ):
            errors.append(
                f"spec.target.health.path must be a relative URL path starting with '/', got {health_path!r}"
            )

    source = target.get("source")
    if isinstance(source, dict):
        repo = str(source.get("repo", ""))
        if not repo:
            errors.append("spec.target.source.repo is required when a source is declared")
        else:
            _check_url(repo, "spec.target.source.repo", errors, schemes=("http", "https", "ssh"))
        commit = str(source.get("commit", ""))
        if commit and (commit.startswith("-") or ".." in commit or not _SAFE_COMMIT_RE.match(commit)):
            errors.append(f"spec.target.source.commit contains invalid ref characters: {commit!r}")
        if source.get("dir") is not None:
            _check_safe_name(source.get("dir"), "spec.target.source.dir", errors, required=False)

    if target_kind == "kvm":
        _validate_kvm_target(target, errors)
    elif target_kind == "container":
        _validate_container_target(target, spec, errors)
    return errors


def resolve_environment(
    ref: LabEnvironmentRef,
    workspace_dir: Path,
) -> tuple[dict[str, Any], Path]:
    """Resolve the effective environment document of a project.

    Args:
        ref: The reference declared by the workspace manifest.
        workspace_dir: Root directory of the project workspace.

    Returns:
        The resolved document and the path of the document it was read from.
    """
    document_path = locate_document(ref, workspace_dir)
    document = read_document(document_path)
    if ref.overrides:
        document = apply_overrides(document, ref.overrides)
    return document, document_path
