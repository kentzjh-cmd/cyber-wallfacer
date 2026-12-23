"""Read-only live adapters for SafeLine CE (WAF), Wazuh (EDR), Kubernetes, and AWS IAM.

The collectors in :mod:`wallfacer.collectors` normalize *snapshots*. These
adapters produce those snapshots from a running control plane without ever
mutating it: they only issue ``GET`` requests plus the single login call
required to obtain a bearer token.

All adapters are dependency-free (stdlib only) so the project keeps its
zero-third-party-party runtime guarantee.
"""

from __future__ import annotations

from wallfacer.collectors.live.aws_iam import (
    DEFAULT_IAM_CREDENTIAL_ENV_KEYS,
    AwsIamApiClient,
    AwsIamSnapshotExporter,
)
from wallfacer.collectors.live.k8s import (
    DEFAULT_K8S_RESOURCES,
    K8sApiClient,
    K8sSnapshotExporter,
)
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
    "AwsIamApiClient",
    "AwsIamSnapshotExporter",
    "DEFAULT_IAM_CREDENTIAL_ENV_KEYS",
    "DEFAULT_K8S_RESOURCES",
    "K8sApiClient",
    "K8sSnapshotExporter",
    "SafeLineClient",
    "SafeLineSnapshotExporter",
    "WazuhClient",
    "WazuhSnapshotExporter",
    "encrypt_safeline_password",
]
