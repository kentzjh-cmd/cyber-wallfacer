"""Pure-stdlib lightweight schema and secret-hygiene validator for ``wallfacer.yaml`` (S4-2)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer._yaml_fallback import load_yaml_or_json
from wallfacer.models import ConnectorMode, ControlLayer

_VALID_LAYERS: frozenset[str] = frozenset(layer.value for layer in ControlLayer)
_VALID_MODES: frozenset[str] = frozenset(mode.value for mode in ConnectorMode)
_VALID_SANDBOXES: frozenset[str] = frozenset({"", "local_rule", "twin", "live"})
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_SECRET_KEY_FRAGMENTS: tuple[str, ...] = (
    "password",
    "secret",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "token",
    "bearer",
)
_PLAINTEXT_SECRET_VALUE_RE = re.compile(
    r"(?i)^(bearer\s+\S+|basic\s+\S+|sk-[a-z0-9_-]{8,}|ghp_[a-z0-9]{10,}|akia[0-9a-z]{12,})"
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
            if (
                lowered != "secret_env_keys"
                and lowered not in _AUTH_META_FIELD_NAMES
                and not lowered.endswith("_env")
                and not lowered.endswith("_env_key")
                and not lowered.endswith("_env_keys")
                and any(frag in lowered for frag in _SECRET_KEY_FRAGMENTS)
                and isinstance(v, str)
                and v.strip()
                and not _ENV_PLACEHOLDER_ONLY_RE.match(v.strip())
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
        if _PLAINTEXT_SECRET_VALUE_RE.match(value.strip()):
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
            raw = load_yaml_or_json(path.read_text(encoding="utf-8"))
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
                                        severity="warning",
                                        message=(
                                            f"Environment variable name {env_key!r} should be "
                                            "UPPER_SNAKE_CASE."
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

    _scan_plaintext_secrets(raw, "$", issues)
    has_errors = any(issue.severity == "error" for issue in issues)
    return ManifestValidationResult(valid=not has_errors, issues=tuple(issues))


__all__ = [
    "ManifestValidationIssue",
    "ManifestValidationResult",
    "validate_workspace_manifest",
]
