"""Builder that turns a verification environment template into a running lab.

The builder is the executable half of the template layer. It renders the
artifacts described in :mod:`wallfacer.lab.render`, materialises the target
disk and seed images, starts the managed control-plane components and boots
the target, then waits until the workload actually answers.

All commands are executed through :mod:`subprocess` with an explicit argument
list, so no template value is ever evaluated by a shell.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.lab.errors import LabBuildError
from wallfacer.lab.render import (
    render_bootstrap,
    render_cloud_init,
    render_component_env,
    render_env_file,
    render_meta_data,
    render_qemu_args,
)
from wallfacer.lab.target import ContainerTarget
from wallfacer.lab.template import (
    TemplateError,
    repository_root,
    validate_document,
)

DEFAULT_STATE_DIRNAME = ".lab"
CLOUD_IMAGE_DIRNAME = "cloud-images"

_SAFE_REL_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SAFE_COMMIT_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


@dataclass(slots=True)
class ComponentStatus:
    """Runtime state of one environment component."""

    component_id: str
    kind: str
    state: str
    detail: str = ""


@dataclass(slots=True)
class LabStatus:
    """Runtime state of the whole verification environment."""

    name: str
    state: str
    components: list[ComponentStatus] = field(default_factory=list)
    target: ComponentStatus | None = None
    endpoints: dict[str, str] = field(default_factory=dict)


def _run(
    arguments: list[str],
    *,
    check: bool = True,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a command without a shell."""
    completed = subprocess.run(  # noqa: S603
        arguments,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=capture,
        text=True,
        check=False,
    )
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise LabBuildError(
            f"command failed ({completed.returncode}): {' '.join(arguments)}\n{detail}"
        )
    return completed


def _require_tool(name: str) -> str:
    """Return the path of a required host tool."""
    path = shutil.which(name)
    if not path:
        raise LabBuildError(f"required tool not found on PATH: {name}")
    return path


class LabBuilder:
    """Build and operate a sandbox verification environment."""

    def __init__(
        self,
        document: dict[str, Any],
        workspace_dir: Path,
        *,
        template_path: Path | None = None,
        state_dir: Path | None = None,
        secrets: dict[str, str] | None = None,
    ) -> None:
        self.document = document
        self.workspace_dir = Path(workspace_dir)
        self.template_path = template_path
        self.state_dir = Path(state_dir) if state_dir else self.workspace_dir / DEFAULT_STATE_DIRNAME
        self.secrets = dict(secrets or {})

    # -- layout ------------------------------------------------------------------
    @property
    def spec(self) -> dict[str, Any]:
        """Return the ``spec`` mapping of the resolved document."""
        return dict(self.document.get("spec") or {})

    @property
    def target(self) -> dict[str, Any]:
        """Return the target specification."""
        return dict(self.spec.get("target") or {})

    @property
    def components(self) -> list[dict[str, Any]]:
        """Return the component specifications."""
        components = self.spec.get("components")
        return [c for c in components if isinstance(c, dict)] if isinstance(components, list) else []

    @property
    def vm_dir(self) -> Path:
        """Return the directory holding the target disk and seed images."""
        return self.state_dir / "vm"

    @property
    def render_dir(self) -> Path:
        """Return the directory holding the rendered artifacts."""
        return self.state_dir / "render"

    @property
    def compose_env_dir(self) -> Path:
        """Return the directory holding the per-component compose env files."""
        return self.state_dir / "compose"

    @property
    def target_kind(self) -> str:
        """Return the kind of the target (``kvm`` or ``container``)."""
        return str(self.target.get("kind", "kvm"))

    @property
    def is_container_target(self) -> bool:
        """Return whether the target is realised as a docker container."""
        return self.target_kind == "container"

    def container_target(self) -> ContainerTarget:
        """Return the container driver of the target."""
        return ContainerTarget(self)

    def target_name(self) -> str:
        """Return the name of the target workload."""
        return self._safe_rel_token(
            str(self.target.get("name", "wallfacer-target")), "spec.target.name"
        )

    @staticmethod
    def _safe_rel_token(raw: str, field_name: str) -> str:
        if not raw or ".." in raw or "/" in raw or "\\" in raw or not _SAFE_REL_TOKEN_RE.match(raw):
            raise LabBuildError(
                f"{field_name} must be a safe single path segment matching "
                f"^[A-Za-z0-9][A-Za-z0-9._-]*$, got {raw!r}"
            )
        return raw

    @staticmethod
    def _write_secret_file(target_path: Path, content: str) -> None:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            target_path.parent.chmod(0o700)
        except OSError:
            pass
        tmp_path = target_path.with_name(f".{target_path.name}.tmp.{os.getpid()}")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, target_path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    # -- resolution --------------------------------------------------------------
    def resolve_compose_file(self, raw: str) -> Path:
        """Resolve the compose file of a component."""
        path = Path(raw).expanduser()
        if path.is_absolute():
            return path
        roots: list[Path] = []
        if self.template_path is not None:
            roots.append(self.template_path.parent)
        roots.extend([self.workspace_dir, repository_root()])
        roots.append(Path(__file__).resolve().parent / "assets")
        for root in roots:
            resolved_root = root.resolve()
            candidate = (resolved_root / path).resolve()
            if candidate.is_relative_to(resolved_root) and candidate.is_file():
                return candidate
        raise LabBuildError(f"compose file {raw!r} not found")

    def source_checkout(self) -> Path:
        """Return the path of the target source checkout inside the workspace."""
        source = self.target.get("source") or {}
        directory = self._safe_rel_token(str(source.get("dir", "app")), "spec.target.source.dir")
        repos_root = (self.workspace_dir / "repos").resolve()
        candidate = (repos_root / directory).resolve()
        if not candidate.is_relative_to(repos_root):
            raise LabBuildError(f"source checkout path escapes repos/: {directory!r}")
        return self.workspace_dir / "repos" / directory

    def ensure_source_checkout(self) -> Path:
        """Clone the target source into the workspace when it is missing.

        The checkout is the very same tree the static analysis reads, so the
        running workload and the scanned code always share one commit.

        Returns:
            The path of the source checkout.
        """
        source = self.target.get("source") or {}
        repo = str(source.get("repo", ""))
        commit = str(source.get("commit", ""))
        checkout = self.source_checkout()
        if repo:
            parsed = urllib.parse.urlsplit(repo)
            if repo.startswith("-") or parsed.scheme.lower() not in ("http", "https", "ssh") or not parsed.hostname:
                raise LabBuildError(f"unsafe spec.target.source.repo URL: {repo!r}")
        if commit and (commit.startswith("-") or ".." in commit or not _SAFE_COMMIT_RE.match(commit)):
            raise LabBuildError(f"unsafe spec.target.source.commit ref: {commit!r}")
        if repo and not (checkout / ".git").is_dir():
            _require_tool("git")
            checkout.parent.mkdir(parents=True, exist_ok=True)
            _run(["git", "clone", "--depth", "1", "--", repo, str(checkout)])
        if commit and repo:
            _run(
                ["git", "-C", str(checkout), "fetch", "--depth", "1", "--", "origin", commit],
                check=False,
            )
            _run(["git", "-C", str(checkout), "checkout", "-q", commit, "--"])
        return checkout

    def build_source_tarball(self, destination: Path) -> Path | None:
        """Package the target source checkout into a compressed archive.

        The archive is written to a temporary file and moved into place, so a
        container that still has the previous archive mounted never observes a
        half written file.

        Args:
            destination: Path of the archive to create.

        Returns:
            The archive path, or ``None`` when no checkout is present.
        """
        checkout = self.source_checkout()
        if not checkout.is_dir():
            return None
        destination.parent.mkdir(parents=True, exist_ok=True)
        partial = destination.with_name(destination.name + ".part")
        _run(
            [
                "tar",
                "-C",
                str(checkout.parent),
                "--exclude=node_modules",
                "--exclude=.git",
                "--exclude=dist",
                "--exclude=build",
                "-czf",
                str(partial),
                checkout.name,
            ]
        )
        partial.replace(destination)
        return destination

    def ensure_ssh_key(self, directory: Path) -> Path:
        """Create the SSH key pair used to reach the target.

        Args:
            directory: Directory the key pair is stored in.

        Returns:
            The path of the private key.
        """
        directory.mkdir(parents=True, exist_ok=True)
        ssh_key = directory / "id_ed25519"
        if not ssh_key.is_file():
            _require_tool("ssh-keygen")
            _run(
                [
                    "ssh-keygen",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-f",
                    str(ssh_key),
                    "-C",
                    self.target_name(),
                ]
            )
        return ssh_key

    # -- rendering ---------------------------------------------------------------
    def component_secrets(self, component: dict[str, Any]) -> dict[str, str]:
        """Return the resolved secret values a component needs.

        Secrets are never stored in the template: the component only names the
        environment keys, and the values come from the workspace ``.env.local``
        or the process environment.
        """
        resolved: dict[str, str] = {}
        for key in component.get("secret_env_keys") or []:
            value = self.secrets.get(str(key)) or os.environ.get(str(key), "")
            if value:
                resolved[str(key)] = value
        return resolved

    def render(self) -> list[Path]:
        """Render every artifact of the environment and return their paths."""
        self.render_dir.mkdir(parents=True, exist_ok=True)
        self.compose_env_dir.mkdir(parents=True, exist_ok=True)
        written: list[Path] = []

        env_path = self.render_dir / "lab.env"
        env_path.write_text(render_env_file(self.document), encoding="utf-8")
        written.append(env_path)

        for component in self.components:
            if not isinstance(component.get("compose"), dict):
                continue
            component_id = self._safe_rel_token(
                str(component.get("id", "component")), "spec.components[].id"
            )
            env_file = self.compose_env_dir / f"{component_id}.env"
            self._write_secret_file(
                env_file,
                render_component_env(component, self.component_secrets(component)),
            )
            written.append(env_file)

        bootstrap_path = self.render_dir / "bootstrap.sh"
        bootstrap_path.write_text(render_bootstrap(self.document), encoding="utf-8")
        bootstrap_path.chmod(0o755)
        written.append(bootstrap_path)

        if self.is_container_target:
            written.append(self.container_target().render_bootstrap())
        return written

    # -- build -------------------------------------------------------------------
    def build(self) -> dict[str, Any]:
        """Materialise the target artifacts of the environment.

        A KVM target produces a disk image, a cloud-init seed and the source
        CD; a container target produces the provisioning script and the source
        archive that are mounted into the container.

        Returns:
            The paths (and values) of the generated artifacts.
        """
        if self.is_container_target:
            return self.container_target().build()

        target = self.target
        image = target.get("image") or {}
        source = target.get("source") or {}
        name = self.target_name()
        source_dir = self._safe_rel_token(str(source.get("dir", "app")), "spec.target.source.dir")

        self.vm_dir.mkdir(parents=True, exist_ok=True)
        cloud_dir = self.vm_dir / CLOUD_IMAGE_DIRNAME
        cloud_dir.mkdir(parents=True, exist_ok=True)

        url = str(image.get("url", ""))
        parsed_url = urllib.parse.urlsplit(url)
        img_filename = self._safe_rel_token(Path(parsed_url.path or url).name, "spec.target.image.url")
        cloud_image = cloud_dir / img_filename
        if not cloud_image.is_file():
            if not url:
                raise LabBuildError("spec.target.image.url is required")
            if url.startswith("-") or parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.hostname:
                raise LabBuildError(f"unsafe spec.target.image.url: {url!r}")
            _require_tool("curl")
            partial = cloud_image.with_suffix(cloud_image.suffix + ".part")
            _run(["curl", "-fL", "--retry", "3", "--retry-delay", "5", "-o", str(partial), "--", url])
            partial.replace(cloud_image)

        disk = self.vm_dir / f"{name}.qcow2"
        if not disk.is_file():
            _require_tool("qemu-img")
            _run(
                [
                    "qemu-img",
                    "create",
                    "-f",
                    "qcow2",
                    "-F",
                    "qcow2",
                    "-b",
                    str(cloud_image),
                    str(disk),
                    f"{int(target.get('disk_gb', 20))}G",
                ]
            )

        ssh_key = self.ensure_ssh_key(self.vm_dir)
        public_key = ssh_key.with_suffix(".pub").read_text(encoding="utf-8").strip()

        self.ensure_source_checkout()

        source_tar = self.build_source_tarball(self.vm_dir / f"{source_dir}-src.tar.gz")
        source_iso = self.vm_dir / f"{source_dir}-src.iso"
        if source_tar is not None:
            _require_tool("genisoimage")
            # The image is built aside and moved into place: a guest that
            # still has the previous source CD mounted keeps reading it.
            partial_iso = source_iso.with_name(source_iso.name + ".part")
            _run(
                [
                    "genisoimage",
                    "-quiet",
                    # Rock Ridge keeps the POSIX file name; without it the guest
                    # would only see the truncated ISO 9660 name.
                    "-r",
                    "-J",
                    "-o",
                    str(partial_iso),
                    "-graft-points",
                    str(source_tar),
                ]
            )
            partial_iso.replace(source_iso)

        bootstrap = render_bootstrap(self.document)
        bootstrap_path = self.render_dir / "bootstrap.sh"
        bootstrap_path.parent.mkdir(parents=True, exist_ok=True)
        bootstrap_path.write_text(bootstrap, encoding="utf-8")
        bootstrap_path.chmod(0o755)
        user_data = self.render_dir / "user-data.yaml"
        user_data.write_text(
            render_cloud_init(self.document, public_key, bootstrap), encoding="utf-8"
        )
        meta_data = self.render_dir / "meta-data.yaml"
        meta_data.write_text(
            render_meta_data(self.document, time.strftime("%Y%m%d%H%M%S")), encoding="utf-8"
        )

        seed_iso = self.vm_dir / "seed.iso"
        _require_tool("cloud-localds")
        _run(["cloud-localds", str(seed_iso), str(user_data), str(meta_data)])

        return {
            "cloud_image": cloud_image,
            "disk": disk,
            "seed": seed_iso,
            "source": source_iso,
            "ssh_key": ssh_key,
            "bootstrap": bootstrap_path,
        }

    # -- compose -----------------------------------------------------------------
    def compose_command(self, component: dict[str, Any], *extra: str) -> list[str]:
        """Return the ``docker compose`` command line of a managed component."""
        compose = component.get("compose") or {}
        compose_file = self.resolve_compose_file(str(compose.get("file", "")))
        component_id = self._safe_rel_token(
            str(component.get("id", "component")), "spec.components[].id"
        )
        env_file = self.compose_env_dir / f"{component_id}.env"
        project = self._safe_rel_token(
            str(compose.get("project") or f"wallfacer-{component_id}"),
            "spec.components[].compose.project",
        )
        return [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "--env-file",
            str(env_file),
            "-p",
            project,
            *extra,
        ]

    def ensure_networks(self) -> list[str]:
        """Create the docker networks a component declares.

        The networks are declared ``external`` in the compose files so that
        ``docker compose down`` never removes them; the builder creates them
        on demand instead.

        Returns:
            The names of the networks that exist afterwards.
        """
        _require_tool("docker")
        created: list[str] = []
        for component in self.components:
            compose = component.get("compose") or {}
            for network in compose.get("networks") or []:
                name = str(network)
                inspect = _run(["docker", "network", "inspect", name], check=False)
                if inspect.returncode != 0:
                    _run(["docker", "network", "create", name])
                    created.append(name)
        return created

    def start_components(self) -> list[str]:
        """Start every managed component and return their ids."""
        started: list[str] = []
        self.ensure_networks()
        for component in self.components:
            if not isinstance(component.get("compose"), dict):
                continue
            _require_tool("docker")
            _run(self.compose_command(component, "up", "-d"))
            started.append(str(component.get("id", "")))
        return started

    def stop_components(self) -> list[str]:
        """Stop every managed component and return their ids."""
        stopped: list[str] = []
        for component in self.components:
            if not isinstance(component.get("compose"), dict):
                continue
            _run(self.compose_command(component, "down"), check=False)
            stopped.append(str(component.get("id", "")))
        return stopped

    # -- target ------------------------------------------------------------------
    def target_paths(self) -> dict[str, Path]:
        """Return the file system paths used by the target."""
        name = self.target_name()
        source_dir = self._safe_rel_token(
            str((self.target.get("source") or {}).get("dir", "app")), "spec.target.source.dir"
        )
        return {
            "disk": self.vm_dir / f"{name}.qcow2",
            "seed": self.vm_dir / "seed.iso",
            "source": self.vm_dir / f"{source_dir}-src.iso",
            "serial": self.vm_dir / "serial.sock",
            "pid": self.vm_dir / "qemu.pid",
            "log": self.vm_dir / "qemu.log",
            "ssh_key": self.vm_dir / "id_ed25519",
        }

    def target_running(self) -> bool:
        """Return whether the target process is alive."""
        if self.is_container_target:
            return self.container_target().running()
        pid_file = self.target_paths()["pid"]
        if not pid_file.is_file():
            return False
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return False
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True

    def start_target(self) -> None:
        """Boot the target workload in the background."""
        if self.is_container_target:
            self.container_target().start()
            return
        paths = self.target_paths()
        if self.target_running():
            return
        if not paths["disk"].is_file():
            raise LabBuildError("target disk is missing, run the build step first")
        paths["serial"].unlink(missing_ok=True)
        arguments = render_qemu_args(self.document, paths)
        _require_tool("qemu-system-x86_64")
        with paths["log"].open("a", encoding="utf-8") as log_file:
            completed = subprocess.run(  # noqa: S603
                arguments,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                check=False,
            )
        if completed.returncode != 0:
            tail = paths["log"].read_text(encoding="utf-8")[-2000:]
            raise LabBuildError(f"qemu failed to start:\n{tail}")

    def stop_target(self) -> None:
        """Shut the target workload down."""
        if self.is_container_target:
            self.container_target().stop()
            return
        paths = self.target_paths()
        if not paths["pid"].is_file():
            return
        try:
            pid = int(paths["pid"].read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            paths["pid"].unlink(missing_ok=True)
            return
        if pid <= 0:
            paths["pid"].unlink(missing_ok=True)
            return
        proc_cmdline = Path(f"/proc/{pid}/cmdline")
        if proc_cmdline.is_file():
            try:
                cmdline_text = proc_cmdline.read_bytes().decode("utf-8", errors="ignore").lower()
            except OSError:
                # Fail closed on unreadable /proc/<pid>/cmdline so PID reuse never kills another user's process.
                paths["pid"].unlink(missing_ok=True)
                return
            if "qemu" not in cmdline_text:
                paths["pid"].unlink(missing_ok=True)
                return
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        for _ in range(30):
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(1)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        paths["pid"].unlink(missing_ok=True)

    def ssh_command(self, remote_command: str) -> list[str]:
        """Return the SSH command line used to reach the target."""
        ssh = self.target.get("ssh") or {}
        ssh_user = self._safe_rel_token(str(ssh.get("user", "wallfacer")), "spec.target.ssh.user")
        ssh_key = (
            self.container_target().directory / "id_ed25519"
            if self.is_container_target
            else self.target_paths()["ssh_key"]
        )
        return [
            "ssh",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=10",
            "-i",
            str(ssh_key),
            "-p",
            str(int(ssh.get("port", 18022))),
            "--",
            f"{ssh_user}@127.0.0.1",
            remote_command,
        ]

    def wait_for_ssh(self, attempts: int = 60, delay: int = 5) -> bool:
        """Wait until the target answers.

        A container target without an SSH endpoint is reachable as soon as its
        container runs; every other target is probed over SSH.
        """
        if self.is_container_target and not self.container_target().ssh_enabled:
            return self.container_target().running()
        for _ in range(attempts):
            completed = _run(self.ssh_command("true"), check=False)
            if completed.returncode == 0:
                return True
            time.sleep(delay)
        return False

    def health_url(self) -> str:
        """Return the URL of the target health endpoint."""
        import urllib.parse

        app = self.target.get("app") or {}
        health = self.target.get("health") or {}
        raw_path = str(health.get("path", "/"))
        if (
            not raw_path.startswith("/")
            or raw_path.startswith("//")
            or "@" in raw_path
            or "://" in raw_path
            or any(ch.isspace() for ch in raw_path)
        ):
            raise ValueError(f"Invalid target health path: {raw_path!r}")
        url = f"http://127.0.0.1:{int(app.get('host_port', 18080))}{raw_path}"
        if urllib.parse.urlsplit(url).hostname != "127.0.0.1":
            raise ValueError(f"Health URL escaped loopback host: {url!r}")
        return url

    def check_health(self) -> bool:
        """Return whether the workload answers on its health endpoint."""
        import urllib.error
        import urllib.request

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any) -> None:
                return None

        expected = int((self.target.get("health") or {}).get("expect_status", 200))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        try:
            with opener.open(self.health_url(), timeout=5) as response:
                return int(response.status) == expected
        except urllib.error.HTTPError as exc:
            try:
                return int(exc.code) == expected
            finally:
                exc.close()
        except (OSError, ValueError):
            return False

    def wait_for_health(self, attempts: int = 120, delay: int = 5) -> bool:
        """Wait until the workload answers on its health endpoint."""
        for _ in range(attempts):
            if self.check_health():
                return True
            time.sleep(delay)
        return False

    # -- WAF provisioning ---------------------------------------------------------
    def substitute_placeholders(self, text: str) -> str:
        """Expand the environment placeholders of a template value."""
        app = self.target.get("app") or {}
        spec_network = self.spec.get("network") or {}
        gateway = str(spec_network.get("gateway", "172.21.0.1"))
        if self.is_container_target:
            upstream = f"http://{self.target_name()}:{int(app.get('port', 3000))}"
        else:
            upstream = f"http://{gateway}:{app.get('host_port', 18080)}"
        return (
            text.replace("{lab_gateway}", gateway)
            .replace("{target_host_port}", str(app.get("host_port", 18080)))
            .replace("{target_port}", str(app.get("port", 3000)))
            .replace("{target_name}", self.target_name())
            .replace("{target_upstream}", upstream)
        )

    def provision_waf(self) -> dict[str, str]:
        """Point the WAF protection app of the lab at the verification target.

        This is the single place where the Wallfacer mutates a control plane.
        It only touches the protection app the project declares, and only its
        upstream and listener names.

        Returns:
            A mapping of component id to the action that was performed.
        """
        from wallfacer.collectors.live.safeline import SafeLineClient
        from wallfacer.lab.waf import ensure_protection_app

        performed: dict[str, str] = {}
        for component in self.components:
            if str(component.get("kind", "")) != "waf" or not component.get("site"):
                continue
            secrets = self.component_secrets(component)
            password = next(iter(secrets.values()), "")
            if not password:
                raise LabBuildError(
                    f"component {component.get('id')!r} needs a console credential "
                    f"(secret_env_keys={component.get('secret_env_keys')})"
                )
            verify_tls = bool(component.get("verify_tls", False))
            ca_bundle = str(component.get("ca_bundle", ""))
            client = SafeLineClient(
                base_url=str(component.get("api_base_url", "")),
                username=str(component.get("username", "admin")),
                password=password,
                verify_tls=verify_tls,
                ca_bundle=ca_bundle,
            )
            site = component.get("site") or {}
            server_names = [
                self.substitute_placeholders(str(name))
                for name in (site.get("server_names") or [])
            ]
            upstream = self.substitute_placeholders(str(site.get("upstream", "")))
            if not upstream:
                raise LabBuildError(f"component {component.get('id')!r} has no site upstream")
            gateway = str((self.spec.get("network") or {}).get("gateway", "172.21.0.1"))
            ensure_protection_app(
                client,
                server_names=server_names,
                upstream=upstream,
                comment=str(site.get("comment", "")),
                ports=[str(port) for port in (site.get("ports") or ["80"])],
                allowed_upstream_hosts={self.target_name(), gateway, "127.0.0.1", "localhost"},
            )
            performed[str(component.get("id", "waf"))] = f"{upstream} ({', '.join(server_names)})"
        return performed

    # -- lifecycle ---------------------------------------------------------------
    def target_failure_detail(self) -> str:
        """Return the diagnostic tail of a target that failed to become healthy."""
        if self.is_container_target:
            return self.container_target().logs(tail=40).strip()[-2000:]
        log_path = self.target_paths()["log"]
        if log_path.is_file():
            return log_path.read_text(encoding="utf-8", errors="replace").strip()[-2000:]
        return ""

    def up(self, *, wait: bool = True) -> LabStatus:
        """Build if needed, start the components and boot the target."""
        errors = validate_document(self.document)
        if errors:
            raise LabBuildError("invalid verification environment:\n- " + "\n- ".join(errors))
        self.render()
        # The build step is idempotent: it skips the artifacts that already
        # exist (cloud image, disk, checkout) and refreshes the rendered ones.
        self.build()
        self.start_components()
        self.start_target()
        reachable = self.wait_for_ssh() if wait else False
        healthy = self.wait_for_health() if (wait and reachable) else False
        if reachable and healthy:
            self.provision_waf()
        status = self.status(reachable=reachable, healthy=healthy)
        if status.target is not None and not healthy:
            status.target.detail = self.target_failure_detail()
        return status

    def down(self) -> LabStatus:
        """Stop the target and the managed components."""
        self.stop_target()
        self.stop_components()
        return self.status()

    def status(self, *, reachable: bool | None = None, healthy: bool | None = None) -> LabStatus:
        """Return the runtime state of the environment."""
        name = str((self.document.get("metadata") or {}).get("name", "verification-environment"))
        components: list[ComponentStatus] = []
        for component in self.components:
            component_id = str(component.get("id", ""))
            kind = str(component.get("kind", ""))
            if not isinstance(component.get("compose"), dict):
                components.append(ComponentStatus(component_id, kind, "external"))
                continue
            completed = _run(
                self.compose_command(component, "ps", "-q", "--status", "running"),
                check=False,
            )
            state = "running" if (completed.returncode == 0 and bool(completed.stdout.strip())) else "stopped"
            components.append(ComponentStatus(component_id, kind, state))

        running = self.target_running()
        if reachable is None:
            if self.is_container_target and not self.container_target().ssh_enabled:
                reachable = running
            else:
                reachable = (
                    running and _run(self.ssh_command("true"), check=False).returncode == 0
                )
        if healthy is None:
            healthy = reachable and self.check_health()
        target_state = "running" if running else "stopped"
        if running and not reachable:
            target_state = "unreachable"
        elif reachable and healthy:
            target_state = "healthy"
        elif reachable:
            target_state = "unhealthy"

        app = self.target.get("app") or {}
        ssh = self.target.get("ssh") or {}
        endpoints = {
            "target": f"http://127.0.0.1:{int(app.get('host_port', 18080))}",
        }
        if ssh.get("port"):
            endpoints["ssh"] = f"127.0.0.1:{int(ssh.get('port', 18022))}"
        overall = "running" if target_state == "healthy" else target_state
        return LabStatus(
            name=name,
            state=overall,
            components=components,
            target=ComponentStatus(self.target_name(), "target", target_state),
            endpoints=endpoints,
        )

    def destroy(self) -> None:
        """Remove every generated artifact of the environment."""
        self.down()
        if self.is_container_target:
            self.container_target().remove()
        if self.state_dir.exists():
            shutil.rmtree(self.state_dir, ignore_errors=True)


def load_builder(
    ref: Any,
    workspace_dir: Path,
    *,
    state_dir: Path | None = None,
    secrets: dict[str, str] | None = None,
) -> tuple[LabBuilder, Path]:
    """Resolve the environment of a project and return a ready builder.

    Args:
        ref: The :class:`~wallfacer.models.LabEnvironmentRef` of the project.
        workspace_dir: Root directory of the project workspace.
        state_dir: Override for the directory holding the generated state.
        secrets: Secret values resolved from the workspace ``.env.local``.

    Returns:
        The builder and the path of the document it was resolved from.
    """
    from wallfacer.lab.template import resolve_environment

    document, document_path = resolve_environment(ref, workspace_dir)
    errors = validate_document(document)
    if errors:
        raise TemplateError(
            f"invalid verification environment ({document_path}):\n- " + "\n- ".join(errors)
        )
    builder = LabBuilder(
        document,
        workspace_dir,
        template_path=document_path,
        state_dir=state_dir,
        secrets=secrets,
    )
    return builder, document_path


def describe_status(status: LabStatus) -> str:
    """Render a :class:`LabStatus` as a human readable summary."""
    lines = [f"environment: {status.name}", f"state      : {status.state}"]
    if status.target is not None:
        lines.append(f"target     : {status.target.component_id} [{status.target.state}]")
    for component in status.components:
        detail = f" - {component.detail}" if component.detail else ""
        lines.append(f"component  : {component.component_id} [{component.state}]{detail}")
    for key, value in sorted(status.endpoints.items()):
        lines.append(f"endpoint   : {key} = {value}")
    return "\n".join(lines)


__all__ = [
    "ComponentStatus",
    "LabBuildError",
    "LabBuilder",
    "LabStatus",
    "describe_status",
    "load_builder",
]
