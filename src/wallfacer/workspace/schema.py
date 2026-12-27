"""Pure-stdlib lightweight schema and secret-hygiene validator for ``wallfacer.yaml`` (S4-2)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from wallfacer._yaml_fallback import load_yaml_or_json
from wallfacer.models import LLM_ROLES, ConnectorMode, ControlLayer

_VALID_LAYERS: frozenset[str] = frozenset(layer.value for layer in ControlLayer)
_VALID_MODES: frozenset[str] = frozenset(mode.value for mode in ConnectorMode)
_VALID_SANDBOXES: frozenset[str] = frozenset({"", "local_rule", "twin", "live"})
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_FORBIDDEN_SECRET_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|apikey|secret|password|passwd|token|private[_-]?key|access[_-]?key|bearer)"
)
_SOURCE_ROOT_PATH_RE = re.compile(r"^\$\.sources\[\d+\]$")
_PLAINTEXT_SECRET_VALUE_RE = re.compile(
    r"(?i)^(bearer\s+\S+|basic\s+\S+|sk-[a-z0-9_-]{8,}|ghp_[a-z0-9]{10,}|akia[0-9a-z]{12,})"
)
_AUTH_HEADER_ENV_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:bearer|basic)\s+\$\{[A-Z][A-Z0-9_]*\}$"
)


@dataclass(frozen=True, slots=True)
class ManifestValidationIssue:
    """Single schema or secret-hygiene validation finding on a workspace manifest."""

    field_path: str
    severity: str  # "error" | "warning"
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "field_path": self.field_path,
            "severity": self.severity,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class ManifestValidationResult:
    """Aggregate result of validating a ``wallfacer.yaml`` manifest."""

    valid: bool
    issues: tuple[ManifestValidationIssue, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "error_count": sum(1 for i in self.issues if i.severity == "error"),
            "warning_count": sum(1 for i in self.issues if i.severity == "warning"),
            "issues": [i.to_dict() for i in self.issues],
        }


_ENV_PLACEHOLDER_ONLY_RE = re.compile(r"^\$\{[A-Z][A-Z0-9_]*\}$")
_AUTH_META_FIELD_NAMES: frozenset[str] = frozenset(
    {"extract_json_token_path", "token_header", "token_prefix"}
)


def _scan_plaintext_secrets(
    value: Any,
    path: str,
    issues: list[ManifestValidationIssue],
) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            key_str = str(k)
            lowered = key_str.lower()
            child_path = f"{path}.{key_str}"
            if lowered == "secret_env_keys" and not _SOURCE_ROOT_PATH_RE.match(path):
                issues.append(
                    ManifestValidationIssue(
                        field_path=child_path,
                        severity="error",
                        message=(
                            "Misplaced 'secret_env_keys' in manifest; declare env var names "
                            "on each source's top-level 'sources[i].secret_env_keys' only."
                        ),
                    )
                )
            elif (
                lowered != "secret_env_keys"
                and (
                    lowered.endswith("_env")
                    or lowered.endswith("_env_key")
                    or lowered.endswith("_env_keys")
                )
            ):
                env_vals = v if isinstance(v, list) else ([v] if isinstance(v, str) else [])
                for item in env_vals:
                    if isinstance(item, str) and item.strip() and not _ENV_KEY_RE.match(item.strip()):
                        issues.append(
                            ManifestValidationIssue(
                                field_path=child_path,
                                severity="error",
                                message=(
                                    "Environment-key reference field must contain only "
                                    "UPPER_SNAKE_CASE env var names, not plaintext secrets."
                                ),
                            )
                        )
                        break
            elif (
                lowered != "secret_env_keys"
                and lowered not in _AUTH_META_FIELD_NAMES
                and _FORBIDDEN_SECRET_KEY_RE.search(key_str)
                and (
                    (
                        isinstance(v, str)
                        and v.strip()
                        and not _ENV_PLACEHOLDER_ONLY_RE.match(v.strip())
                    )
                    or (isinstance(v, (int, float)) and not isinstance(v, bool))
                    or (
                        isinstance(v, list)
                        and any(
                            (
                                isinstance(item, str)
                                and item.strip()
                                and not _ENV_PLACEHOLDER_ONLY_RE.match(item.strip())
                            )
                            or (isinstance(item, (int, float)) and not isinstance(item, bool))
                            for item in v
                        )
                    )
                )
            ):
                issues.append(
                    ManifestValidationIssue(
                        field_path=child_path,
                        severity="error",
                        message=(
                            "Plaintext credential-like field detected in manifest; "
                            "reference an environment variable name via secret_env_keys instead."
                        ),
                    )
                )
            _scan_plaintext_secrets(v, child_path, issues)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _scan_plaintext_secrets(item, f"{path}[{idx}]", issues)
    elif isinstance(value, str):
        stripped = value.strip()
        if _PLAINTEXT_SECRET_VALUE_RE.match(stripped) and not _AUTH_HEADER_ENV_PLACEHOLDER_RE.match(
            stripped
        ):
            issues.append(
                ManifestValidationIssue(
                    field_path=path,
                    severity="error",
                    message=(
                        "Plaintext bearer/API token value detected in manifest; "
                        "store secrets in .env.local and reference env var names only."
                    ),
                )
            )
        elif _url_has_userinfo(stripped):
            issues.append(
                ManifestValidationIssue(
                    field_path=path,
                    severity="error",
                    message=(
                        "Embedded URL credentials detected in manifest; "
                        "store secrets in .env.local and reference env var names only."
                    ),
                )
            )


def _url_has_userinfo(url: str) -> bool:
    """Return whether a URL with a scheme embeds credentials in its authority component."""
    if "://" not in url:
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.username is not None or parsed.password is not None


def _validate_llm_pool(raw_llm: Any, issues: list[ManifestValidationIssue]) -> None:
    """Validate the optional ``llm`` provider-pool section of a workspace manifest.

    The section declares *where* a model lives and *which* environment variable
    holds its credential, never the credential itself, so a workspace can route
    the Planner and the extraction workers to different providers without
    leaking a secret into the manifest.
    """
    if not isinstance(raw_llm, dict):
        issues.append(
            ManifestValidationIssue(
                field_path="llm",
                severity="error",
                message="'llm' must be a mapping.",
            )
        )
        return

    default_role = str(raw_llm.get("default_role") or "").strip()
    if default_role and default_role not in LLM_ROLES:
        issues.append(
            ManifestValidationIssue(
                field_path="llm.default_role",
                severity="error",
                message=(
                    f"Unsupported llm.default_role {default_role!r}; "
                    f"expected one of {sorted(LLM_ROLES)}."
                ),
            )
        )

    providers = raw_llm.get("providers")
    if providers is None:
        return
    if not isinstance(providers, list):
        issues.append(
            ManifestValidationIssue(
                field_path="llm.providers",
                severity="error",
                message="llm.providers must be a list of provider declarations.",
            )
        )
        return

    seen_ids: set[str] = set()
    for index, provider in enumerate(providers):
        prefix = f"llm.providers[{index}]"
        if not isinstance(provider, dict):
            issues.append(
                ManifestValidationIssue(
                    field_path=prefix,
                    severity="error",
                    message="Each llm provider must be a mapping.",
                )
            )
            continue
        provider_id = str(provider.get("provider_id") or "").strip()
        if not provider_id:
            issues.append(
                ManifestValidationIssue(
                    field_path=f"{prefix}.provider_id",
                    severity="error",
                    message="provider_id must be a non-empty string.",
                )
            )
        elif provider_id in seen_ids:
            issues.append(
                ManifestValidationIssue(
                    field_path=f"{prefix}.provider_id",
                    severity="error",
                    message=f"Duplicate llm provider_id {provider_id!r}.",
                )
            )
        else:
            seen_ids.add(provider_id)
        for required in ("base_url", "model"):
            if not str(provider.get(required) or "").strip():
                issues.append(
                    ManifestValidationIssue(
                        field_path=f"{prefix}.{required}",
                        severity="error",
                        message=f"{required} must be a non-empty string.",
                    )
                )
        base_url = str(provider.get("base_url") or "").strip()
        if base_url:
            if not base_url.lower().startswith(("http://", "https://")):
                issues.append(
                    ManifestValidationIssue(
                        field_path=f"{prefix}.base_url",
                        severity="error",
                        message="base_url must be an http:// or https:// URL.",
                    )
                )
            if _url_has_userinfo(base_url):
                issues.append(
                    ManifestValidationIssue(
                        field_path=f"{prefix}.base_url",
                        severity="error",
                        message=(
                            "base_url must not embed credentials; declare the provider "
                            "credential through api_key_env instead."
                        ),
                    )
                )
        api_key_env = provider.get("api_key_env")
        # An empty name means the provider needs no credential at all (a
        # local vLLM or Ollama endpoint), so it is accepted as unconfigured.
        is_unset = isinstance(api_key_env, str) and not api_key_env.strip()
        if api_key_env is not None and not is_unset:
            if not isinstance(api_key_env, str) or not _ENV_KEY_RE.match(api_key_env.strip()):
                issues.append(
                    ManifestValidationIssue(
                        field_path=f"{prefix}.api_key_env",
                        severity="error",
                        message=(
                            "api_key_env must name an UPPER_SNAKE_CASE environment variable, "
                            "not a literal credential."
                        ),
                    )
                )
        roles = provider.get("roles")
        if roles is not None:
            if not isinstance(roles, list):
                issues.append(
                    ManifestValidationIssue(
                        field_path=f"{prefix}.roles",
                        severity="error",
                        message="roles must be a list of role names.",
                    )
                )
            else:
                for role in roles:
                    role_name = str(role).strip()
                    if not role_name:
                        issues.append(
                            ManifestValidationIssue(
                                field_path=f"{prefix}.roles",
                                severity="error",
                                message="Role names must be non-empty strings.",
                            )
                        )
                    elif role_name not in LLM_ROLES:
                        issues.append(
                            ManifestValidationIssue(
                                field_path=f"{prefix}.roles",
                                severity="error",
                                message=(
                                    f"Unsupported llm role {role_name!r}; "
                                    f"expected one of {sorted(LLM_ROLES)}."
                                ),
                            )
                        )
        priority = provider.get("priority")
        if priority is not None and (not isinstance(priority, int) or isinstance(priority, bool)):
            issues.append(
                ManifestValidationIssue(
                    field_path=f"{prefix}.priority",
                    severity="error",
                    message="priority must be an integer (lower means preferred).",
                )
            )
        for numeric in ("cooldown_seconds", "timeout_seconds"):
            value = provider.get(numeric)
            if value is not None and (
                not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0
            ):
                issues.append(
                    ManifestValidationIssue(
                        field_path=f"{prefix}.{numeric}",
                        severity="error",
                        message=f"{numeric} must be a positive number.",
                    )
                )
        max_retries = provider.get("max_retries")
        if max_retries is not None and (
            not isinstance(max_retries, int) or isinstance(max_retries, bool) or max_retries < 0
        ):
            issues.append(
                ManifestValidationIssue(
                    field_path=f"{prefix}.max_retries",
                    severity="error",
                    message="max_retries must be a non-negative integer.",
                )
            )
        context_window = provider.get("context_window")
        if context_window is not None and (
            not isinstance(context_window, int)
            or isinstance(context_window, bool)
            or context_window < 4_096
        ):
            issues.append(
                ManifestValidationIssue(
                    field_path=f"{prefix}.context_window",
                    severity="error",
                    message="context_window must be an integer >= 4096.",
                )
            )


def validate_llm_pool_section(raw_llm: Any) -> list[ManifestValidationIssue]:
    """Validate only the ``llm`` provider-pool section of a workspace manifest.

    The section is validated on its own so a workspace can be loaded without
    re-validating every other section of the manifest.
    """
    issues: list[ManifestValidationIssue] = []
    _validate_llm_pool(raw_llm, issues)
    return issues


def validate_workspace_manifest(
    manifest: dict[str, Any] | str | Path,
) -> ManifestValidationResult:
    """Validate a workspace manifest dict or ``wallfacer.yaml`` file path."""
    issues: list[ManifestValidationIssue] = []
    if isinstance(manifest, (str, Path)):
        path = Path(manifest)
        if path.is_dir():
            path = path / "wallfacer.yaml"
        if not path.is_file():
            issues.append(
                ManifestValidationIssue(
                    field_path="$",
                    severity="error",
                    message=f"Manifest file not found: {path}",
                )
            )
            return ManifestValidationResult(valid=False, issues=tuple(issues))
        try:
            text = path.read_text(encoding="utf-8")
            try:
                import yaml
            except ImportError:
                raw = load_yaml_or_json(text)
            else:
                raw = yaml.safe_load(text) or {}
        except Exception as exc:
            issues.append(
                ManifestValidationIssue(
                    field_path="$",
                    severity="error",
                    message=f"Failed to parse manifest YAML: {exc}",
                )
            )
            return ManifestValidationResult(valid=False, issues=tuple(issues))
    else:
        raw = manifest

    if not isinstance(raw, dict):
        issues.append(
            ManifestValidationIssue(
                field_path="$",
                severity="error",
                message=f"Manifest root must be a mapping, got {type(raw).__name__}",
            )
        )
        return ManifestValidationResult(valid=False, issues=tuple(issues))

    for req_key in ("project_id", "name"):
        val = raw.get(req_key)
        if not isinstance(val, str) or not val.strip():
            issues.append(
                ManifestValidationIssue(
                    field_path=req_key,
                    severity="error",
                    message=f"'{req_key}' must be a non-empty string.",
                )
            )

    disabled_layers = raw.get("disabled_layers")
    if disabled_layers is not None:
        if not isinstance(disabled_layers, list):
            issues.append(
                ManifestValidationIssue(
                    field_path="disabled_layers",
                    severity="error",
                    message="'disabled_layers' must be a list of optional layer names.",
                )
            )
        else:
            for idx, item in enumerate(disabled_layers):
                layer_name = str(item or "").strip().lower()
                if layer_name not in _VALID_LAYERS:
                    issues.append(
                        ManifestValidationIssue(
                            field_path=f"disabled_layers[{idx}]",
                            severity="error",
                            message=(
                                f"Invalid disabled layer {layer_name!r}; "
                                f"expected one of {sorted(_VALID_LAYERS)}."
                            ),
                        )
                    )
                elif layer_name == ControlLayer.CODE.value:
                    issues.append(
                        ManifestValidationIssue(
                            field_path=f"disabled_layers[{idx}]",
                            severity="error",
                            message=(
                                "Layer 'code' is required for white-box analysis and "
                                "cannot be disabled."
                            ),
                        )
                    )

    sources = raw.get("sources")
    if sources is not None:
        if not isinstance(sources, list):
            issues.append(
                ManifestValidationIssue(
                    field_path="sources",
                    severity="error",
                    message="'sources' must be a list of data source entries.",
                )
            )
        else:
            seen_ids: set[str] = set()
            for idx, src in enumerate(sources):
                sp = f"sources[{idx}]"
                if not isinstance(src, dict):
                    issues.append(
                        ManifestValidationIssue(
                            field_path=sp,
                            severity="error",
                            message="Each source entry must be a mapping.",
                        )
                    )
                    continue
                sid = str(src.get("source_id") or "").strip()
                if not sid:
                    issues.append(
                        ManifestValidationIssue(
                            field_path=f"{sp}.source_id",
                            severity="error",
                            message="source_id must be a non-empty string.",
                        )
                    )
                elif sid in seen_ids:
                    issues.append(
                        ManifestValidationIssue(
                            field_path=f"{sp}.source_id",
                            severity="error",
                            message=f"Duplicate source_id '{sid}'.",
                        )
                    )
                else:
                    seen_ids.add(sid)

                layer = str(src.get("layer") or "").strip().lower()
                if layer not in _VALID_LAYERS:
                    issues.append(
                        ManifestValidationIssue(
                            field_path=f"{sp}.layer",
                            severity="error",
                            message=f"Invalid layer {layer!r}; expected one of {sorted(_VALID_LAYERS)}.",
                        )
                    )
                mode = str(src.get("mode") or ConnectorMode.OFFLINE_SNAPSHOT.value).strip().lower()
                if mode not in _VALID_MODES:
                    issues.append(
                        ManifestValidationIssue(
                            field_path=f"{sp}.mode",
                            severity="error",
                            message=f"Invalid mode {mode!r}; expected one of {sorted(_VALID_MODES)}.",
                        )
                    )
                if not str(src.get("provider") or "").strip():
                    issues.append(
                        ManifestValidationIssue(
                            field_path=f"{sp}.provider",
                            severity="error",
                            message="provider must be a non-empty string.",
                        )
                    )
                if not str(src.get("location") or "").strip():
                    issues.append(
                        ManifestValidationIssue(
                            field_path=f"{sp}.location",
                            severity="error",
                            message="location must be a non-empty string.",
                        )
                    )
                env_keys = src.get("secret_env_keys")
                if env_keys is not None:
                    if not isinstance(env_keys, list):
                        issues.append(
                            ManifestValidationIssue(
                                field_path=f"{sp}.secret_env_keys",
                                severity="error",
                                message="secret_env_keys must be a list of environment variable names.",
                            )
                        )
                    else:
                        for k_idx, env_key in enumerate(env_keys):
                            if not isinstance(env_key, str) or not _ENV_KEY_RE.match(env_key.strip()):
                                issues.append(
                                    ManifestValidationIssue(
                                        field_path=f"{sp}.secret_env_keys[{k_idx}]",
                                        severity="error",
                                        message=(
                                            f"Environment variable name {env_key!r} must be "
                                            "UPPER_SNAKE_CASE (never a plaintext secret)."
                                        ),
                                    )
                                )

    verification = raw.get("verification")
    if verification is not None:
        if not isinstance(verification, dict):
            issues.append(
                ManifestValidationIssue(
                    field_path="verification",
                    severity="error",
                    message="'verification' must be a mapping.",
                )
            )
        else:
            sb = str(verification.get("sandbox") or "").strip().lower()
            if sb not in _VALID_SANDBOXES:
                issues.append(
                    ManifestValidationIssue(
                        field_path="verification.sandbox",
                        severity="error",
                        message=(
                            f"Unsupported verification.sandbox {sb!r}; "
                            f"expected one of {sorted(x for x in _VALID_SANDBOXES if x)}."
                        ),
                    )
                )
            ver_opts = verification.get("options")
            if isinstance(ver_opts, dict):
                auth_map = ver_opts.get("auth_headers_env")
                if auth_map is not None:
                    if not isinstance(auth_map, dict):
                        issues.append(
                            ManifestValidationIssue(
                                field_path="verification.options.auth_headers_env",
                                severity="error",
                                message="auth_headers_env must map HTTP header names to env var names.",
                            )
                        )
                    else:
                        for hdr, env_name in auth_map.items():
                            if not isinstance(env_name, str) or not _ENV_KEY_RE.match(env_name.strip()):
                                issues.append(
                                    ManifestValidationIssue(
                                        field_path=f"verification.options.auth_headers_env.{hdr}",
                                        severity="error",
                                        message=(
                                            f"auth_headers_env['{hdr}'] must be an UPPER_SNAKE_CASE "
                                            f"env var name, not a literal value ({env_name!r})."
                                        ),
                                    )
                                )

    if "llm" in raw:
        _validate_llm_pool(raw.get("llm"), issues)

    _scan_plaintext_secrets(raw, "$", issues)
    has_errors = any(issue.severity == "error" for issue in issues)
    return ManifestValidationResult(valid=not has_errors, issues=tuple(issues))


__all__ = [
    "ManifestValidationIssue",
    "ManifestValidationResult",
    "validate_workspace_manifest",
]
