"""Pure deterministic security, redaction, confinement, and anti-hallucination guardrails.

Layer-1 contract: modules in this package may depend ONLY on the Python standard
library, ``wallfacer.models``, and ``wallfacer.paths``. No LLM, HTTP, MCP, graph
mutation, or tool execution logic may live here.
"""

from __future__ import annotations

from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    EVIDENCE_REFS_HINT,
    SKIP_DIRS,
    CodeAuditSessionState,
    SharedWorkLedger,
    build_workspace_map,
    confined_file_fingerprint,
    display_path,
    format_read_ranges_hint,
    is_proxy_or_web_config_path,
    is_secret_env_file,
    is_workspace_control_file,
    iter_confined_files,
    normalize_roots,
    parse_evidence_ref,
    resolve_confined_path,
    verify_code_anchor,
    verify_evidence_refs,
)
from wallfacer.guardrails.epistemic import (
    AgentGuardrailError,
    ToolInputError,
    enforce_epistemic_grading,
    enforce_verdict_evidence,
)
from wallfacer.guardrails.framing import (
    FramedWorkerOutput,
    detect_prompt_injection_markers,
    frame_untrusted_output,
    verify_framed_output,
)
from wallfacer.guardrails.layer_freshness import (
    DEFAULT_MAX_TIME_DRIFT_SECONDS,
    LAYER_FRESHNESS_SCHEMA_VERSION,
    LayerSnapshot,
    collect_layer_snapshots,
    degrade_gates_on_skewed_layers,
    evaluate_layer_freshness,
    invalidate_pruning_for_layers,
    parse_timestamp,
    resolve_freshness_policy,
    stale_layers_for_path,
)
from wallfacer.guardrails.layered_anchors import (
    LAYERED_ANCHOR_SCHEMA_VERSION,
    AnchorKind,
    LayeredAnchor,
    layered_anchor_summary,
    verify_layered_anchor,
    verify_layered_anchors,
)
from wallfacer.guardrails.redactor import (
    LiteralSecretRedactor,
    Redactor,
    RegexRedactor,
)

__all__ = [
    "AgentGuardrailError",
    "AnchorKind",
    "CodeAuditSessionState",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_TIME_DRIFT_SECONDS",
    "EVIDENCE_REFS_HINT",
    "FramedWorkerOutput",
    "LAYERED_ANCHOR_SCHEMA_VERSION",
    "LAYER_FRESHNESS_SCHEMA_VERSION",
    "LayerSnapshot",
    "LayeredAnchor",
    "LiteralSecretRedactor",
    "Redactor",
    "RegexRedactor",
    "SKIP_DIRS",
    "SharedWorkLedger",
    "ToolInputError",
    "build_workspace_map",
    "collect_layer_snapshots",
    "confined_file_fingerprint",
    "degrade_gates_on_skewed_layers",
    "detect_prompt_injection_markers",
    "display_path",
    "enforce_epistemic_grading",
    "enforce_verdict_evidence",
    "evaluate_layer_freshness",
    "format_read_ranges_hint",
    "frame_untrusted_output",
    "invalidate_pruning_for_layers",
    "is_proxy_or_web_config_path",
    "is_secret_env_file",
    "is_workspace_control_file",
    "iter_confined_files",
    "layered_anchor_summary",
    "normalize_roots",
    "parse_evidence_ref",
    "parse_timestamp",
    "resolve_confined_path",
    "resolve_freshness_policy",
    "stale_layers_for_path",
    "verify_code_anchor",
    "verify_evidence_refs",
    "verify_layered_anchor",
    "verify_framed_output",
    "verify_layered_anchors",
]
