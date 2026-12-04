"""Factory for instantiating the verification sandbox declared by a workspace."""

from __future__ import annotations

from pathlib import Path

from wallfacer.graph import GraphStore
from wallfacer.models import WorkspaceConfig
from wallfacer.sandbox.live import LiveHttpSandbox, load_probe_profile
from wallfacer.sandbox.local import LocalRuleSandbox


def build_workspace_sandbox(
    store: GraphStore,
    workspace: WorkspaceConfig,
    sandbox_kind: str | None = None,
) -> LocalRuleSandbox | LiveHttpSandbox:
    """Instantiate the verification sandbox declared by ``workspace``.

    ``verification.sandbox == 'live'`` selects ``LiveHttpSandbox`` using the
    workspace's ``probe_profile``; ``local_rule`` (the default) selects
    ``LocalRuleSandbox``. Raises ``ValueError`` or ``FileNotFoundError`` when a
    declared live sandbox is misconfigured.
    """
    verification = getattr(workspace, "verification", None)
    raw_kind = sandbox_kind if sandbox_kind is not None else getattr(verification, "sandbox", "")
    kind = str(raw_kind or "local_rule").strip()

    if kind == "live":
        profile_rel = str(getattr(verification, "probe_profile", "") or "").strip()
        if not profile_rel:
            raise ValueError(
                "verification.sandbox is 'live' but verification.probe_profile is empty."
            )
        profile_path = Path(profile_rel)
        if not profile_path.is_absolute():
            profile_path = Path(workspace.root_dir) / profile_rel
        if not profile_path.is_file():
            raise FileNotFoundError(f"Probe profile not found: {profile_path}")
        options = getattr(verification, "options", None) or {}
        allow_remote = bool(options.get("allow_remote", False))
        allow_synthesis = (
            bool(options["allow_synthesis"]) if "allow_synthesis" in options else None
        )
        max_synthesized_probes = (
            int(options["max_synthesized_probes"])
            if "max_synthesized_probes" in options and options["max_synthesized_probes"] is not None
            else None
        )
        profile = load_probe_profile(profile_path, allow_remote=allow_remote)
        return LiveHttpSandbox(
            store,
            project_id=workspace.project_id,
            profile=profile,
            allow_remote=allow_remote,
            allow_synthesis=allow_synthesis,
            max_synthesized_probes=max_synthesized_probes,
        )

    if kind in ("", "local_rule"):
        return LocalRuleSandbox(store, project_id=workspace.project_id)

    raise ValueError(f"Unsupported verification sandbox kind: {kind!r}")


__all__ = ["build_workspace_sandbox"]
