"""Target drivers of a verification environment.

A verification environment can realise its target in two ways:

``kvm``
    a QEMU guest provisioned through a cloud-init seed,
``container``
    a docker container provisioned by a generated script.

Both drivers expose the same lifecycle - build, start, stop and inspect - so
the builder, the CLI and the workspace stay agnostic of the concrete runtime.

The container driver never mutates anything outside the lab: it creates one
container with an explicit name, publishes only the ports the template
declares and keeps the project workspace read-only for the container.
"""

from __future__ import annotations

import fcntl
import os
import socket
import struct
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.lab.errors import ContainerTargetError
from wallfacer.lab.render import (
    _SAFE_ENV_KEY_RE,
    container_publish_rules,
    render_container_bootstrap,
    render_container_run,
)

if TYPE_CHECKING:  # pragma: no cover - typing only
    from wallfacer.lab.builder import LabBuilder

#: Directory holding the artifacts of a container target inside the state dir.
CONTAINER_DIRNAME = "container"

_SIOCGIFADDR = 0x8915


def _run(
    arguments: list[str],
    *,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a command without a shell."""
    completed = subprocess.run(  # noqa: S603
        arguments,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and completed.returncode != 0:
        safe_args: list[str] = []
        redact_next_env = False
        for arg in arguments:
            if redact_next_env:
                redact_next_env = False
                if "=" in arg:
                    key, _ = arg.split("=", 1)
                    safe_args.append(f"{key}=[REDACTED]")
                else:
                    safe_args.append("[REDACTED]")
            elif arg in ("-e", "--env"):
                redact_next_env = True
                safe_args.append(arg)
            elif arg.startswith("--env=") and "=" in arg[6:]:
                key, _ = arg[6:].split("=", 1)
                safe_args.append(f"--env={key}=[REDACTED]")
            else:
                safe_args.append(arg)
        detail = (completed.stderr or completed.stdout or "").strip()
        raise ContainerTargetError(
            f"command failed ({completed.returncode}): {' '.join(safe_args)}\n{detail}"
        )
    return completed


def host_owns_address(address: str) -> bool:
    """Return whether the host owns the given IPv4 address.

    The lab gateway is only published when the host really owns it: binding a
    foreign address fails, and a failed ``docker run`` would take the whole
    environment down.
    """
    try:
        packed = socket.inet_aton(address)
    except OSError:
        return False
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _, name in socket.if_nameindex():
            request = struct.pack("256s", name.encode()[:15])
            try:
                info = fcntl.ioctl(probe.fileno(), _SIOCGIFADDR, request)[20:24]
            except OSError:
                # Interfaces without an IPv4 address are not an error here.
                continue
            if info == packed:
                return True
    except OSError:
        return False
    finally:
        probe.close()
    return False


class ContainerTarget:
    """Docker container implementation of a verification environment target."""

    def __init__(self, builder: LabBuilder) -> None:
        self.builder = builder

    # -- layout ------------------------------------------------------------------
    @property
    def directory(self) -> Path:
        """Return the directory holding the container artifacts."""
        return self.builder.state_dir / CONTAINER_DIRNAME

    @property
    def bootstrap_path(self) -> Path:
        """Return the path of the rendered provisioning script."""
        return self.directory / "bootstrap.sh"

    @property
    def source_tar(self) -> Path:
        """Return the path of the source archive delivered to the container."""
        source = self.builder.target.get("source") or {}
        dirname = self.builder._safe_rel_token(str(source.get("dir", "app")), "spec.target.source.dir")
        return self.directory / f"{dirname}-src.tar.gz"

    @property
    def name(self) -> str:
        """Return the name of the container."""
        return self.builder.target_name()

    @property
    def image(self) -> str:
        """Return the image reference of the container."""
        return str((self.builder.target.get("image") or {}).get("url", ""))

    @property
    def network(self) -> str:
        """Return the docker network the container is attached to."""
        container = self.builder.target.get("container") or {}
        spec_network = self.builder.spec.get("network") or {}
        return str(container.get("network") or spec_network.get("name") or "lab-shared")

    @property
    def env_file(self) -> Path:
        """Return the path of the file holding the secret environment of the target."""
        return self.directory / "target.env"

    @property
    def ssh_enabled(self) -> bool:
        """Return whether the template declares an SSH endpoint."""
        return bool(self.builder.target.get("ssh"))

    # -- build -------------------------------------------------------------------
    def render_bootstrap(self) -> Path:
        """Render the provisioning script of the container."""
        self.directory.mkdir(parents=True, exist_ok=True)
        public_key = ""
        if self.ssh_enabled:
            key = self.builder.ensure_ssh_key(self.directory)
            if key.is_file():
                public_key = key.with_suffix(".pub").read_text(encoding="utf-8").strip()
        self.bootstrap_path.write_text(
            render_container_bootstrap(self.builder.document, public_key), encoding="utf-8"
        )
        self.bootstrap_path.chmod(0o755)
        return self.bootstrap_path

    def secret_env(self) -> dict[str, str]:
        """Return the resolved secret environment variables of the target.

        The template only names the variables; the values come from the
        workspace .env.local or from the process environment.
        """
        runtime = self.builder.target.get("runtime") or {}
        declared = runtime.get("secret_env") or {}
        if not isinstance(declared, dict):
            return {}
        resolved: dict[str, str] = {}
        missing: list[str] = []
        for env_name, secret_key in declared.items():
            env_key = str(env_name)
            if not _SAFE_ENV_KEY_RE.match(env_key):
                raise ContainerTargetError(f"invalid secret_env key: {env_key!r}")
            key = str(secret_key or "").strip()
            value = str(self.builder.secrets.get(key) or os.environ.get(key, ""))
            if not value.strip():
                missing.append(f"{env_key} (secret {key})")
                continue
            if "\n" in value or "\r" in value:
                raise ContainerTargetError(
                    f"the secret {key} contains a newline and cannot be injected as an env var"
                )
            resolved[env_key] = value
        if missing:
            raise ContainerTargetError(
                "the target declares secret environment variables that are not available: "
                + ", ".join(missing)
            )
        return resolved

    def write_secret_env_file(self) -> Path | None:
        """Write the secret environment of the target into a 0600 env file.

        The file is handed to docker run with --env-file, so the secret
        values never appear in the process arguments or in an error message.
        """
        resolved = self.secret_env()
        if not resolved:
            return None
        self.directory.mkdir(parents=True, exist_ok=True)
        content = "".join(f"{key}={value}\n" for key, value in sorted(resolved.items()))
        self.builder._write_secret_file(self.env_file, content)
        return self.env_file

    def ensure_image(self) -> None:
        """Pull the image of the target when it is not present yet."""
        if not self.image:
            raise ContainerTargetError("spec.target.image.url is required")
        inspect = _run(["docker", "image", "inspect", self.image], check=False)
        if inspect.returncode == 0:
            return
        _run(["docker", "pull", self.image])

    def ensure_network(self) -> None:
        """Create the lab network when it does not exist yet."""
        inspect = _run(["docker", "network", "inspect", self.network], check=False)
        if inspect.returncode == 0:
            return
        subnet = str((self.builder.spec.get("network") or {}).get("subnet", ""))
        arguments = ["docker", "network", "create", self.network]
        if subnet:
            arguments += ["--subnet", subnet]
        _run(arguments)

    def build(self) -> dict[str, Any]:
        """Prepare every artifact the container needs and return their paths."""
        self.directory.mkdir(parents=True, exist_ok=True)
        self.ensure_image()
        self.builder.ensure_source_checkout()
        source_tar = self.builder.build_source_tarball(self.source_tar)
        if source_tar is None:
            raise ContainerTargetError(
                "the target source checkout is missing; declare spec.target.source.repo"
            )
        bootstrap = self.render_bootstrap()
        artifacts: dict[str, Any] = {
            "bootstrap": bootstrap,
            "source": source_tar,
            "image": self.image,
            "container": self.name,
        }
        env_file = self.write_secret_env_file()
        if env_file is not None:
            artifacts["env_file"] = env_file
        if self.ssh_enabled:
            artifacts["ssh_key"] = self.builder.ensure_ssh_key(self.directory)
        return artifacts

    # -- lifecycle ---------------------------------------------------------------
    def publish_rules(self) -> list[str]:
        """Return the publish rules that can actually be bound on this host."""
        rules: list[str] = []
        gateway = str((self.builder.spec.get("network") or {}).get("gateway", ""))
        for rule in container_publish_rules(self.builder.document):
            host_ip = rule.rsplit(":", 2)[0].strip("[]")
            if host_ip not in ("127.0.0.1", "::1", gateway):
                continue
            if host_ip not in ("127.0.0.1", "::1") and not host_owns_address(host_ip):
                continue
            rules.append(rule)
        return rules

    def running(self) -> bool:
        """Return whether the container is running."""
        inspect = _run(
            ["docker", "inspect", "-f", "{{.State.Running}}", self.name], check=False
        )
        return inspect.returncode == 0 and inspect.stdout.strip() == "true"

    def exists(self) -> bool:
        """Return whether the container exists, running or not."""
        return _run(["docker", "inspect", self.name], check=False).returncode == 0

    def start(self) -> None:
        """Start the container target.

        An existing container is reused: its filesystem still holds the
        installed dependencies, so the provisioning script resumes instead of
        installing everything again.
        """
        if self.running():
            return
        if self.exists():
            _run(["docker", "start", self.name])
            return
        self.remove()
        if not self.bootstrap_path.is_file() or not self.source_tar.is_file():
            self.build()
        self.ensure_network()
        arguments = render_container_run(
            self.builder.document,
            name=self.name,
            bootstrap_path=self.bootstrap_path,
            source_tar=self.source_tar,
            publish=self.publish_rules(),
            env_file=self.env_file if self.env_file.is_file() else None,
        )
        _run(arguments)

    def stop(self) -> None:
        """Stop the container target without removing it."""
        _run(["docker", "stop", self.name], check=False)

    def remove(self) -> None:
        """Remove the container target and everything it wrote."""
        _run(["docker", "rm", "-f", self.name], check=False)

    def logs(self, tail: int = 80) -> str:
        """Return the last log lines of the container."""
        completed = _run(
            ["docker", "logs", "--tail", str(tail), self.name], check=False
        )
        return (completed.stdout or "") + (completed.stderr or "")

    def exec(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        """Run a command inside the container."""
        return _run(["docker", "exec", self.name, *command], check=False)


__all__ = [
    "CONTAINER_DIRNAME",
    "ContainerTarget",
    "ContainerTargetError",
    "host_owns_address",
]
