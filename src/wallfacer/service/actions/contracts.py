"""Unified contracts shared by ``cli/mcp/`` and ``agentcore/`` action adapters."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


class HttpSessionRunner(Protocol):
    """Minimal protocol satisfied by ``wallfacer.sandbox.SandboxHttpSession``."""

    @property
    def max_steps(self) -> int: ...

    @property
    def steps_used(self) -> int: ...

    def request(
        self,
        *,
        method: str = "GET",
        path: str = "/",
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        body: str | None = None,
        json_body: Any = None,
        auth_profile: str = "",
        channel: str = "",
        session_id: str = "default",
        chain_id: str = "",
        gate_id: str = "",
    ) -> Any: ...

    def reset(
        self,
        session_id: str | None = None,
        *,
        clear_history: bool = False,
    ) -> dict[str, Any]: ...

    def receipt_resolver(self) -> Callable[[str], Any]: ...

    def replay_closure(
        self,
        *,
        attack_receipt_ids: Sequence[str] = (),
        attack_steps: Sequence[Mapping[str, Any]] = (),
        attack_indicator_quote: str = "",
        attack_blocked_statuses: Sequence[int] = (400, 401, 403, 404, 409, 422),
        benign_steps: Sequence[Mapping[str, Any]] = (),
        benign_expected_statuses: Sequence[int] = (200, 201, 202, 204),
    ) -> Any: ...


@dataclass(slots=True)
class ActionContext:
    """Pure execution context passed into every ``service/actions/`` function."""

    project_id: str = "default"
    workspace: Any = None
    ws_dir: Path | None = None
    store: Any = None
    manager: Any = None
    sandbox: Any = None
    http_session: HttpSessionRunner | None = None
    redactor: Any = None
    allowed_roots: tuple[Path, ...] = ()
    code_roots: tuple[Path, ...] = ()
    code_session: Any = None
    max_file_bytes: int = 2 * 1024 * 1024
    state_lock: Any = None
    dispatcher: Any = None
    verified_sandbox_gates: dict[tuple[str, str], set[Any]] | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ActionResult:
    """Structured result returned by unified domain actions."""

    data: dict[str, Any]
    state_hint: dict[str, Any] = field(default_factory=dict)
    mutated_graph: bool = False


__all__ = [
    "ActionContext",
    "ActionResult",
    "HttpSessionRunner",
]
