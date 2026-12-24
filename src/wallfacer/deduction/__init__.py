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
    AgentDeductionReport,
    WallbreakerAgentEngine,
)
from wallfacer.deduction.code_audit import (  # noqa: E402
    CodeAuditAgent,
    CodeAuditReport,
    resolve_workspace_code_roots,
)
from wallfacer.deduction.collaboration import (  # noqa: E402
    COLLABORATION_TRANSITIONS,
    AsyncCollaborationCoordinator,
    CollaborationBlackboard,
    CollaborationPhase,
    CollaborationReport,
    CollaborationTelemetry,
    DeterministicStrategist,
    ThreatStrategistAgent,
    VerificationExecutorAgent,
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

__all__ = [
    "COLLABORATION_TRANSITIONS",
    "COMPOSED_CHAIN_SCHEMA_VERSION",
    "DEFAULT_BRIEF_MAX_ITEMS",
    "AgentDeductionReport",
    "AsyncCollaborationCoordinator",
    "ChainComposition",
    "CodeAuditAgent",
    "CodeAuditReport",
    "CollaborationBlackboard",
    "CollaborationPhase",
    "CollaborationReport",
    "CollaborationTelemetry",
    "CrossLayerAuditBrief",
    "CveAssessment",
    "DeductionEngine",
    "DeterministicStrategist",
    "ThreatStrategistAgent",
    "VerificationContextCompiler",
    "VerificationExecutorAgent",
    "WallbreakerAgentEngine",
    "WallbreakerDeductionEngine",
    "assess_cve_node",
    "build_cross_layer_brief",
    "check_package_code_reachability",
    "compose_chains",
    "composition_summary",
    "deduce_cve_chains",
    "resolve_workspace_code_roots",
]
