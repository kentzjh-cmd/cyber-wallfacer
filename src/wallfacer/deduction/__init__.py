"""Wallbreaker (破壁人): Cyber Kill Chain tail-first local reverse-deduction engine."""

from __future__ import annotations

from typing import Protocol

from wallfacer.graph import GraphStore
from wallfacer.models import AttackChain


class DeductionEngine(Protocol):
    """Contract for P1->P2->P3 reverse-priority deduction anchored at code workloads/sinks."""

    def deduce_chains(
        self,
        store: GraphStore,
        anchor_node_id: str,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Trace and prioritize chains from ``anchor_node_id`` evaluating P1->P2->P3 gates."""
        ...


from wallfacer.deduction.agent_engine import (  # noqa: E402
    MODE_SYSTEM_PROMPTS,
    MODE_TOOL_PROJECTION,
    AgentDeductionReport,
    InvestigationEngine,
    WallbreakerAgentEngine,
    project_tools_for_mode,
)
from wallfacer.deduction.code_audit import (  # noqa: E402
    CodeAuditAgent,
    CodeAuditReport,
    resolve_workspace_code_roots,
)
from wallfacer.deduction.collab_telemetry import (  # noqa: E402
    CollaborationReport,
    CollaborationTelemetry,
)
from wallfacer.deduction.composition import (  # noqa: E402
    COMPOSED_CHAIN_SCHEMA_VERSION,
    ChainComposition,
    compose_chains,
    composition_summary,
)
from wallfacer.deduction.context_brief import (  # noqa: E402
    DEFAULT_BRIEF_MAX_ITEMS,
    CrossLayerAuditBrief,
    build_cross_layer_brief,
)
from wallfacer.deduction.context_compiler import VerificationContextCompiler  # noqa: E402
from wallfacer.deduction.cve_verifier import (  # noqa: E402
    CveAssessment,
    assess_cve_node,
    check_package_code_reachability,
    deduce_cve_chains,
)
from wallfacer.deduction.engine import WallbreakerDeductionEngine  # noqa: E402
from wallfacer.deduction.evidence_packet import (  # noqa: E402
    RoundZeroEvidencePacket,
    assemble_evidence_packet,
)
from wallfacer.deduction.frontier import (  # noqa: E402
    BroadcastResult,
    FoldedChainGroup,
    UncertaintyItem,
    broadcast_representative_verdict,
    build_uncertainty_frontier,
    equivalence_class_key,
    fold_equivalence_classes,
)

__all__ = [
    "COMPOSED_CHAIN_SCHEMA_VERSION",
    "DEFAULT_BRIEF_MAX_ITEMS",
    "MODE_SYSTEM_PROMPTS",
    "MODE_TOOL_PROJECTION",
    "AgentDeductionReport",
    "BroadcastResult",
    "ChainComposition",
    "CodeAuditAgent",
    "CodeAuditReport",
    "CollaborationReport",
    "CollaborationTelemetry",
    "CrossLayerAuditBrief",
    "CveAssessment",
    "DeductionEngine",
    "FoldedChainGroup",
    "InvestigationEngine",
    "RoundZeroEvidencePacket",
    "UncertaintyItem",
    "VerificationContextCompiler",
    "WallbreakerAgentEngine",
    "WallbreakerDeductionEngine",
    "assess_cve_node",
    "assemble_evidence_packet",
    "broadcast_representative_verdict",
    "build_cross_layer_brief",
    "build_uncertainty_frontier",
    "check_package_code_reachability",
    "compose_chains",
    "composition_summary",
    "deduce_cve_chains",
    "equivalence_class_key",
    "fold_equivalence_classes",
    "project_tools_for_mode",
    "resolve_workspace_code_roots",
]
