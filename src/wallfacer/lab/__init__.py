"""Templated sandbox verification environments.

The package turns a declarative *verification environment* document into a
running lab:

* :mod:`wallfacer.lab.template` locates, overrides and validates the document,
* :mod:`wallfacer.lab.render` renders the build artifacts from it,
* :mod:`wallfacer.lab.target` drives the target runtime (KVM guest or container),
* :mod:`wallfacer.lab.builder` materialises the artifacts and operates them,
* :mod:`wallfacer.lab.waf` provisions the WAF protection app of the lab.

Every module is dependency free so the package keeps its zero-third-party
runtime guarantee.
"""

from __future__ import annotations

from wallfacer.lab.builder import (
    ComponentStatus,
    LabBuilder,
    LabStatus,
    describe_status,
    load_builder,
)
from wallfacer.lab.errors import ContainerTargetError, LabBuildError, WafProvisioningError
from wallfacer.lab.render import (
    container_publish_rules,
    render_bootstrap,
    render_cloud_init,
    render_component_env,
    render_container_bootstrap,
    render_container_run,
    render_env_file,
    render_meta_data,
    render_qemu_args,
    render_systemd_unit,
)
from wallfacer.lab.target import ContainerTarget
from wallfacer.lab.template import (
    COMPONENT_KINDS,
    RUNTIME_KINDS,
    TARGET_KINDS,
    TEMPLATE_API_VERSION,
    TEMPLATE_KIND,
    TemplateError,
    apply_overrides,
    locate_document,
    package_template_dir,
    read_document,
    repository_root,
    resolve_environment,
    validate_document,
)

__all__ = [
    "COMPONENT_KINDS",
    "ComponentStatus",
    "ContainerTarget",
    "ContainerTargetError",
    "LabBuildError",
    "LabBuilder",
    "LabStatus",
    "RUNTIME_KINDS",
    "TARGET_KINDS",
    "TEMPLATE_API_VERSION",
    "TEMPLATE_KIND",
    "TemplateError",
    "WafProvisioningError",
    "apply_overrides",
    "container_publish_rules",
    "describe_status",
    "load_builder",
    "locate_document",
    "package_template_dir",
    "read_document",
    "render_bootstrap",
    "render_cloud_init",
    "render_component_env",
    "render_container_bootstrap",
    "render_container_run",
    "render_env_file",
    "render_meta_data",
    "render_qemu_args",
    "render_systemd_unit",
    "repository_root",
    "resolve_environment",
    "validate_document",
]
