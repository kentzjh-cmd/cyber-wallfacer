"""Read-only live adapters for SafeLine CE (WAF) and Wazuh (EDR) control planes.

The collectors in :mod:`wallfacer.collectors` normalize *snapshots*. These
adapters produce those snapshots from a running control plane without ever
mutating it: they only issue ``GET`` requests plus the single login call
required to obtain a bearer token.

Both adapters are dependency-free (stdlib only) so the project keeps its
zero-third-party-party runtime guarantee.
"""

from __future__ import annotations

from wallfacer.collectors.live.safeline import (
    SafeLineClient,
    SafeLineSnapshotExporter,
    encrypt_safeline_password,
)
from wallfacer.collectors.live.wazuh import (
    WazuhClient,
    WazuhSnapshotExporter,
)

__all__ = [
    "SafeLineClient",
    "SafeLineSnapshotExporter",
    "WazuhClient",
    "WazuhSnapshotExporter",
    "encrypt_safeline_password",
]
