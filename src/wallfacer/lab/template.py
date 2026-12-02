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

import json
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


class TemplateError(ValueError):
    """Raised when a verification environment template cannot be resolved."""


def _parse_document(text: str) -> Any:
    """Parse a YAML or JSON template document."""
    try:
        import yaml  # type: ignore[import-untyped]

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
    """Return the ordered lookup candidates for a template reference."""
    path = Path(raw).expanduser()
    if path.is_absolute():
        return [path]
    roots = [workspace_dir, repository_root(), package_template_dir().parent]
    return [root / path for root in roots]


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
    result = json.loads(json.dumps(document))
    for raw_path, value in overrides.items():
        parts = [part for part in str(raw_path).split(".") if part]
        if not parts:
            continue
        cursor: Any = result
        for position, part in enumerate(parts[:-1]):
            nxt = parts[position + 1]
            if isinstance(cursor, list):
                index = _descend_into_list(cursor, part)
                if index is None:
                    index = int(part) if part.lstrip("-").isdigit() else -1
                    if not 0 <= index < len(cursor):
                        raise TemplateError(f"override path {raw_path!r} does not resolve")
                cursor = cursor[index]
                continue
            if not isinstance(cursor, dict):
                raise TemplateError(f"override path {raw_path!r} does not resolve")
            if part not in cursor or not isinstance(cursor[part], (dict, list)):
                cursor[part] = {}
            cursor = cursor[part]
            if isinstance(cursor, list) and not _descend_into_list(cursor, nxt):
                pass
        last = parts[-1]
        if isinstance(cursor, list):
            index = _descend_into_list(cursor, last)
            if index is None:
                index = int(last) if last.lstrip("-").isdigit() else -1
                if not 0 <= index < len(cursor):
                    raise TemplateError(f"override path {raw_path!r} does not resolve")
            cursor[index] = value
        elif isinstance(cursor, dict):
            cursor[last] = value
        else:
            raise TemplateError(f"override path {raw_path!r} does not resolve")
    return result


def _as_int(value: Any, field: str, errors: list[str]) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        errors.append(f"{field} must be an integer, got {value!r}")
        return 0


def _check_port(value: Any, field: str, errors: list[str]) -> None:
    port = _as_int(value, field, errors)
    if port and not 1 <= port <= _MAX_PORT:
        errors.append(f"{field} must be within 1..{_MAX_PORT}, got {port}")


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
    parts = [part for part in str(entry).split(":") if part]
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
    ssh = target.get("ssh")
    if not isinstance(ssh, dict):
        errors.append("spec.target.ssh must be a mapping")
    else:
        _check_port(ssh.get("port"), "spec.target.ssh.port", errors)
        if not str(ssh.get("user", "")):
            errors.append("spec.target.ssh.user is required")
    service = target.get("service")
    if not isinstance(service, dict):
        errors.append("spec.target.service must be a mapping")
    else:
        for field in ("unit", "user", "working_dir"):
            if not str(service.get(field, "")):
                errors.append(f"spec.target.service.{field} is required")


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

    gateway = str((spec.get("network") or {}).get("gateway", ""))
    allowed = {"127.0.0.1"}
    if gateway:
        allowed.add(gateway)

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
                f"lab gateway {gateway!r}, got {host_ip!r}"
            )
        _check_port(host_port, f"spec.target.container.publish[{index}] host port", errors)
        _check_port(container_port, f"spec.target.container.publish[{index}] container port", errors)

    volumes = container.get("volumes")
    if volumes is not None and not isinstance(volumes, list):
        errors.append("spec.target.container.volumes must be a list")
    env = container.get("env")
    if env is not None and not isinstance(env, dict):
        errors.append("spec.target.container.env must be a mapping")
    command = container.get("command")
    if command is not None and not isinstance(command, list):
        errors.append("spec.target.container.command must be a list")
    if "workdir" in container and not str(container.get("workdir", "")):
        errors.append("spec.target.container.workdir must not be empty")

    ssh = target.get("ssh")
    if ssh is not None:
        if not isinstance(ssh, dict):
            errors.append("spec.target.ssh must be a mapping")
        else:
            _check_port(ssh.get("port"), "spec.target.ssh.port", errors)
            if not str(ssh.get("user", "")):
                errors.append("spec.target.ssh.user is required")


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
        if not component_id:
            errors.append(f"spec.components[{index}].id is required")
        elif component_id in seen:
            errors.append(f"duplicate component id {component_id!r}")
        else:
            seen.add(component_id)
        kind = str(component.get("kind", ""))
        if kind not in COMPONENT_KINDS:
            errors.append(
                f"spec.components[{index}].kind must be one of "
                f"{sorted(COMPONENT_KINDS)}, got {kind!r}"
            )
        compose = component.get("compose")
        if isinstance(compose, dict):
            if not str(compose.get("file", "")):
                errors.append(f"spec.components[{index}].compose.file is required")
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
    if not str(target.get("name", "")):
        errors.append("spec.target.name is required")
    image = target.get("image")
    if not isinstance(image, dict) or not str(image.get("url", "")):
        errors.append("spec.target.image.url is required")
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
        if runtime_kind == "node" and not str(runtime.get("version", "")):
            errors.append("spec.target.runtime.version is required for the node runtime")
    health = target.get("health")
    if not isinstance(health, dict) or not str(health.get("path", "")):
        errors.append("spec.target.health.path is required")
    source = target.get("source")
    if isinstance(source, dict) and not str(source.get("repo", "")):
        errors.append("spec.target.source.repo is required when a source is declared")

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
