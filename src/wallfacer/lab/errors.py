"""Exceptions shared across verification environment builders and drivers."""

from __future__ import annotations


class LabBuildError(RuntimeError):
    """Raised when a verification environment cannot be built or started."""


class ContainerTargetError(LabBuildError):
    """Raised when a container target cannot be built or started."""


class WafProvisioningError(LabBuildError):
    """Raised when the protection app cannot be provisioned."""


__all__ = ["ContainerTargetError", "LabBuildError", "WafProvisioningError"]
