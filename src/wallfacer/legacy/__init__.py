"""Quarantined legacy dual-agent blackboard package (frozen, opt-in via --collaborate).

Per ``AGENTS.md`` and P4-D, new N5/N6+ capabilities MUST NOT depend on this
package. The only sanctioned runtime entrypoint from mainstream code is the
lazy import inside ``wallfacer.service.pipeline.WorkspacePipelineService.collaborate``.
"""

from __future__ import annotations

from wallfacer.legacy.blackboard import CollaborationBlackboard
from wallfacer.legacy.collab_agents import (
    DeterministicStrategist,
    ThreatStrategistAgent,
    VerificationExecutorAgent,
)
from wallfacer.legacy.collaboration import (
    COLLABORATION_TRANSITIONS,
    AsyncCollaborationCoordinator,
    CollaborationPhase,
)
from wallfacer.legacy.strategist_tools import (
    CancelChainTasksTool,
    CollaborationBlackboardProtocol,
    DispatchVerificationTaskTool,
    ExpandChainAnchorTool,
    RecordVerifiedGateVerdictTool,
    build_strategist_tools,
    validate_dispatch_preflight,
)

__all__ = [
    "COLLABORATION_TRANSITIONS",
    "AsyncCollaborationCoordinator",
    "CancelChainTasksTool",
    "CollaborationBlackboard",
    "CollaborationBlackboardProtocol",
    "CollaborationPhase",
    "DeterministicStrategist",
    "DispatchVerificationTaskTool",
    "ExpandChainAnchorTool",
    "RecordVerifiedGateVerdictTool",
    "ThreatStrategistAgent",
    "VerificationExecutorAgent",
    "build_strategist_tools",
    "validate_dispatch_preflight",
]
