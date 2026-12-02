"""Unit tests for the templated sandbox verification environment."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.lab import (
    LabBuilder,
    TemplateError,
    apply_overrides,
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
    resolve_environment,
    validate_document,
)
from wallfacer.models import LabEnvironmentRef


def _document() -> dict:
    """Return a minimal but complete verification environment document."""
    return {
        "apiVersion": "wallfacer.dev/v1",
        "kind": "VerificationEnvironment",
        "metadata": {"name": "demo"},
        "spec": {
            "network": {"name": "lab-shared", "subnet": "172.21.0.0/16", "gateway": "172.21.0.1"},
            "components": [
                {
                    "id": "neo4j",
                    "kind": "graph",
                    "compose": {
                        "file": "compose/neo4j.compose.yml",
                        "project": "wallfacer-neo4j",
                        "env": {"NEO4J_HTTP_PORT": "7475"},
                    },
                },
                {
                    "id": "wazuh",
                    "kind": "edr",
                    "external": True,
                    "secret_env_keys": ["WAZUH_API_PASSWORD"],
                },
            ],
            "target": {
                "kind": "kvm",
                "name": "demo-target",
                "hostname": "demo-target.lab.local",
                "image": {"url": "https://example.invalid/demo.img", "os": "ubuntu-24.04"},
                "vcpu": 2,
                "memory_mb": 2048,
                "disk_gb": 10,
                "network": {"subnet": "192.168.56.0/24", "gateway": "192.168.56.1", "ip": "192.168.56.10"},
                "ssh": {"port": 18022, "user": "wallfacer"},
                "app": {"port": 3000, "host_port": 18080},
                "source": {"repo": "https://example.invalid/app.git", "commit": "", "dir": "app"},
                "runtime": {
                    "kind": "node",
                    "version": "v22.22.3",
                    "mirror": "https://mirror.invalid/node",
                    "registry": "https://registry.invalid",
                    "install": "npm ci",
                    "start": "node build/app",
                    "env": {"NODE_ENV": "production", "PORT": "3000"},
                },
                "service": {"user": "app", "unit": "demo", "working_dir": "/srv/app"},
                "health": {"path": "/health", "expect_status": 200, "timeout_seconds": 60},
            },
        },
    }


def _container_document() -> dict:
    """Return a verification environment whose target is a container."""
    return {
        "apiVersion": "wallfacer.dev/v1",
        "kind": "VerificationEnvironment",
        "metadata": {"name": "demo-container"},
        "spec": {
            "network": {"name": "lab-shared", "subnet": "172.21.0.0/16", "gateway": "172.21.0.1"},
            "components": [],
            "target": {
                "kind": "container",
                "name": "demo-target",
                "hostname": "demo-target.lab.local",
                "image": {"url": "ubuntu:24.04", "os": "ubuntu-24.04"},
                "container": {
                    "network": "lab-shared",
                    "workdir": "/srv/app",
                    "publish": ["127.0.0.1:18080:3000", "172.21.0.1:18080:3000"],
                },
                "app": {"port": 3000, "host_port": 18080},
                "source": {"repo": "https://example.invalid/app.git", "commit": "", "dir": "app"},
                "runtime": {
                    "kind": "node",
                    "version": "v22.22.3",
                    "mirror": "https://mirror.invalid/node",
                    "registry": "https://registry.invalid",
                    "install": "npm ci",
                    "start": "node build/app",
                    "env": {"NODE_ENV": "production", "PORT": "3000", "HOST": "0.0.0.0"},
                },
                "health": {"path": "/health", "expect_status": 200, "timeout_seconds": 60},
            },
        },
    }


class OverrideTests(unittest.TestCase):
    """Dotted-path overrides patch a template without editing it."""

    def test_scalar_override(self) -> None:
        patched = apply_overrides(_document(), {"spec.target.name": "other-target"})
        self.assertEqual(patched["spec"]["target"]["name"], "other-target")

    def test_nested_override_creates_missing_levels(self) -> None:
        patched = apply_overrides(_document(), {"spec.target.runtime.env.DEBUG": "1"})
        self.assertEqual(patched["spec"]["target"]["runtime"]["env"]["DEBUG"], "1")

    def test_component_is_addressed_by_id_not_index(self) -> None:
        patched = apply_overrides(
            _document(), {"spec.components.wazuh.external": False}
        )
        components = {c["id"]: c for c in patched["spec"]["components"]}
        self.assertFalse(components["wazuh"]["external"])
        self.assertTrue(components["neo4j"]["compose"]["file"])

    def test_original_document_is_not_modified(self) -> None:
        document = _document()
        apply_overrides(document, {"spec.target.name": "other-target"})
        self.assertEqual(document["spec"]["target"]["name"], "demo-target")

    def test_unresolvable_path_is_rejected(self) -> None:
        with self.assertRaises(TemplateError):
            apply_overrides(_document(), {"spec.components.missing.env.KEY": "x"})


class ValidationTests(unittest.TestCase):
    """Structural problems are reported before anything is built."""

    def test_valid_document_has_no_errors(self) -> None:
        self.assertEqual(validate_document(_document()), [])

    def test_wrong_kind_is_rejected(self) -> None:
        document = _document()
        document["kind"] = "SomethingElse"
        self.assertTrue(any("kind must be" in error for error in validate_document(document)))

    def test_missing_target_name_is_rejected(self) -> None:
        document = _document()
        del document["spec"]["target"]["name"]
        self.assertTrue(any("target.name" in error for error in validate_document(document)))

    def test_unknown_component_kind_is_rejected(self) -> None:
        document = _document()
        document["spec"]["components"][0]["kind"] = "unknown-kind"
        self.assertTrue(any("kind must be one of" in error for error in validate_document(document)))

    def test_component_needs_compose_or_external(self) -> None:
        document = _document()
        del document["spec"]["components"][0]["compose"]
        self.assertTrue(
            any("compose file" in error for error in validate_document(document)),
        )

    def test_duplicate_component_ids_are_rejected(self) -> None:
        document = _document()
        document["spec"]["components"].append(dict(document["spec"]["components"][0]))
        self.assertTrue(any("duplicate component id" in error for error in validate_document(document)))

    def test_out_of_range_port_is_rejected(self) -> None:
        document = _document()
        document["spec"]["target"]["ssh"]["port"] = 70000
        self.assertTrue(any("must be within" in error for error in validate_document(document)))

    def test_missing_health_path_is_rejected(self) -> None:
        document = _document()
        del document["spec"]["target"]["health"]["path"]
        self.assertTrue(any("health.path" in error for error in validate_document(document)))


class RenderingTests(unittest.TestCase):
    """The rendered artifacts carry the values of the template."""

    def test_cloud_init_carries_the_ssh_key_and_packages(self) -> None:
        rendered = render_cloud_init(_document(), "ssh-ed25519 AAAA test", "#!/bin/sh\n")
        self.assertIn("ssh-ed25519 AAAA test", rendered)
        self.assertIn("hostname: demo-target", rendered)
        self.assertIn("- build-essential", rendered)
        self.assertIn("/etc/wallfacer/bootstrap.sh", rendered)

    def test_meta_data_carries_a_fresh_instance_id(self) -> None:
        rendered = render_meta_data(_document(), "20260101000000")
        self.assertIn("instance-id: demo-target-20260101000000", rendered)

    def test_bootstrap_script_is_target_specific(self) -> None:
        rendered = render_bootstrap(_document())
        self.assertIn("APP_DIR='/srv/app'", rendered)
        self.assertIn("UNIT='demo'", rendered)
        self.assertIn("APP_USER='app'", rendered)
        self.assertIn("HEALTH_PATH='/health'", rendered)
        self.assertIn("node-v22.22.3-linux-", rendered)
        self.assertIn("npm ci", rendered)
        self.assertNotIn("juice", rendered.lower())

    def test_systemd_unit_uses_the_service_account(self) -> None:
        rendered = render_systemd_unit("demo", "app", "/srv/app", "node build/app", "Demo")
        self.assertIn("User=app", rendered)
        self.assertIn("WorkingDirectory=/srv/app", rendered)
        self.assertIn("ExecStart=/bin/sh -c 'node build/app'", rendered)
        self.assertIn("EnvironmentFile=-/etc/wallfacer/target.env", rendered)

    def test_component_env_merges_resolved_secrets(self) -> None:
        rendered = render_component_env(
            {"id": "wazuh", "compose": {"env": {"WAZUH_API_USER": "wazuh-wui"}}},
            {"WAZUH_API_PASSWORD": "s3cret"},
        )
        self.assertIn("WAZUH_API_USER=wazuh-wui", rendered)
        self.assertIn("WAZUH_API_PASSWORD=s3cret", rendered)

    def test_env_file_summarises_the_endpoints(self) -> None:
        rendered = render_env_file(_document())
        self.assertIn("WALLFACER_TARGET_NAME=demo-target", rendered)
        self.assertIn("WALLFACER_TARGET_HOST_PORT=18080", rendered)

    def test_qemu_arguments_publish_the_host_forwards(self) -> None:
        paths = {
            "disk": Path("/tmp/demo.qcow2"),
            "seed": Path("/tmp/seed.iso"),
            "source": Path("/tmp/source.iso"),
            "serial": Path("/tmp/serial.sock"),
            "pid": Path("/tmp/qemu.pid"),
        }
        arguments = render_qemu_args(_document(), paths)
        joined = " ".join(arguments)
        self.assertIn("hostfwd=tcp:127.0.0.1:18022-:22", joined)
        self.assertIn("hostfwd=tcp:127.0.0.1:18080-:3000", joined)
        self.assertIn("hostfwd=tcp:172.21.0.1:18080-:3000", joined)
        self.assertIn("net=192.168.56.0/24", joined)


class ResolutionTests(unittest.TestCase):
    """A project either references a shared template or ships its own file."""

    def test_project_file_is_resolved_and_overridden(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            (workspace / "environment.yaml").write_text(
                json.dumps(_document(), indent=2), encoding="utf-8"
            )
            document, path = resolve_environment(
                LabEnvironmentRef(file="environment.yaml", overrides={"spec.target.name": "patched"}),
                workspace,
            )
        self.assertEqual(path.name, "environment.yaml")
        self.assertEqual(document["spec"]["target"]["name"], "patched")

    def test_missing_reference_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TemplateError):
                resolve_environment(LabEnvironmentRef(), Path(tmp))

    def test_missing_file_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TemplateError):
                resolve_environment(LabEnvironmentRef(file="nope.yaml"), Path(tmp))


class BuilderTests(unittest.TestCase):
    """The builder resolves the environment specific values."""

    def _builder(self, tmp: str, overrides: dict | None = None) -> LabBuilder:
        document = _document()
        if overrides:
            document = apply_overrides(document, overrides)
        return LabBuilder(document, Path(tmp))

    def test_placeholders_expand_to_the_lab_values(self) -> None:
        builder = self._builder("/tmp")
        self.assertEqual(
            builder.substitute_placeholders("http://{lab_gateway}:{target_host_port}"),
            "http://172.21.0.1:18080",
        )
        self.assertEqual(
            builder.substitute_placeholders("{target_name}:{target_port}"),
            "demo-target:3000",
        )

    def test_source_checkout_lives_in_the_workspace(self) -> None:
        builder = self._builder("/tmp")
        self.assertEqual(builder.source_checkout(), Path("/tmp/repos/app"))

    def test_state_dir_defaults_into_the_workspace(self) -> None:
        builder = self._builder("/tmp")
        self.assertEqual(builder.state_dir, Path("/tmp/.lab"))
        self.assertEqual(builder.vm_dir, Path("/tmp/.lab/vm"))

    def test_secrets_come_from_the_resolved_values(self) -> None:
        builder = LabBuilder(_document(), Path("/tmp"), secrets={"WAZUH_API_PASSWORD": "s3cret"})
        component = {
            "id": "wazuh",
            "secret_env_keys": ["WAZUH_API_PASSWORD", "MISSING_KEY"],
        }
        resolved = builder.component_secrets(component)
        self.assertEqual(resolved, {"WAZUH_API_PASSWORD": "s3cret"})

    def test_compose_command_pins_the_project_and_env_file(self) -> None:
        builder = self._builder("/tmp")
        component = {
            "id": "neo4j",
            "compose": {"file": "compose/neo4j.compose.yml", "project": "wallfacer-neo4j"},
        }
        command = builder.compose_command(component, "up", "-d")
        self.assertEqual(command[:2], ["docker", "compose"])
        self.assertIn("-p", command)
        self.assertIn("wallfacer-neo4j", command)
        self.assertTrue(command[-2:] == ["up", "-d"])

    def test_health_url_points_at_the_published_port(self) -> None:
        builder = self._builder("/tmp")
        self.assertEqual(builder.health_url(), "http://127.0.0.1:18080/health")

    def test_health_check_fails_without_a_running_target(self) -> None:
        document = _document()
        document["spec"]["target"]["app"]["host_port"] = 1
        builder = LabBuilder(document, Path("/tmp"))
        self.assertFalse(builder.check_health())


class ContainerTargetTests(unittest.TestCase):
    """A container target is described, validated and rendered like a KVM one."""

    def test_container_document_validates(self) -> None:
        self.assertEqual(validate_document(_container_document()), [])

    def test_container_target_does_not_need_ssh(self) -> None:
        document = _container_document()
        self.assertNotIn("ssh", document["spec"]["target"])
        self.assertEqual(validate_document(document), [])

    def test_publish_rule_may_not_bind_a_lan_address(self) -> None:
        document = _container_document()
        document["spec"]["target"]["container"]["publish"] = ["0.0.0.0:18080:3000"]
        errors = validate_document(document)
        self.assertTrue(any("may only bind 127.0.0.1" in error for error in errors))

    def test_publish_rule_must_be_understandable(self) -> None:
        document = _container_document()
        document["spec"]["target"]["container"]["publish"] = ["3000"]
        errors = validate_document(document)
        self.assertTrue(any("must look like" in error for error in errors))

    def test_publish_port_range_is_checked(self) -> None:
        document = _container_document()
        document["spec"]["target"]["container"]["publish"] = ["127.0.0.1:70000:3000"]
        errors = validate_document(document)
        self.assertTrue(any("must be within" in error for error in errors))

    def test_default_publish_rules_cover_loopback_and_gateway(self) -> None:
        rules = container_publish_rules(_container_document())
        self.assertIn("127.0.0.1:18080:3000", rules)
        self.assertIn("172.21.0.1:18080:3000", rules)

    def test_bootstrap_script_provisions_without_systemd(self) -> None:
        rendered = render_container_bootstrap(_container_document(), "ssh-ed25519 AAAA test")
        self.assertIn("APP_DIR='/srv/app'", rendered)
        self.assertIn("SRC_TAR='/mnt/wallfacer-src.tar.gz'", rendered)
        self.assertIn("npm ci", rendered)
        self.assertIn("node build/app", rendered)
        self.assertNotIn("systemctl", rendered)

    def test_bootstrap_script_prefers_the_delivered_source(self) -> None:
        rendered = render_container_bootstrap(_container_document())
        self.assertIn("tar -xzf", rendered)
        self.assertIn("git clone --depth 1", rendered)

    def test_run_arguments_publish_and_mount(self) -> None:
        arguments = render_container_run(
            _container_document(),
            name="demo-target",
            bootstrap_path=Path("/tmp/bootstrap.sh"),
            source_tar=Path("/tmp/app-src.tar.gz"),
            publish=["127.0.0.1:18080:3000"],
        )
        joined = " ".join(arguments)
        self.assertIn("--network lab-shared", joined)
        self.assertIn("-p 127.0.0.1:18080:3000", joined)
        self.assertIn("/tmp/bootstrap.sh:/opt/wallfacer/bootstrap.sh:ro", joined)
        self.assertIn("/tmp/app-src.tar.gz:/mnt/wallfacer-src.tar.gz:ro", joined)
        self.assertIn("ubuntu:24.04", joined)
        self.assertIn("HOST=0.0.0.0", joined)

    def test_builder_dispatches_to_the_container_driver(self) -> None:
        builder = LabBuilder(_container_document(), Path("/tmp"))
        self.assertEqual(builder.target_kind, "container")
        self.assertTrue(builder.is_container_target)
        self.assertEqual(
            builder.container_target().source_tar,
            Path("/tmp/.lab/container/app-src.tar.gz"),
        )

    def test_container_upstream_uses_the_container_name(self) -> None:
        builder = LabBuilder(_container_document(), Path("/tmp"))
        self.assertEqual(
            builder.substitute_placeholders("{target_upstream}"),
            "http://demo-target:3000",
        )

    def test_kvm_upstream_uses_the_lab_gateway(self) -> None:
        builder = LabBuilder(_document(), Path("/tmp"))
        self.assertEqual(
            builder.substitute_placeholders("{target_upstream}"),
            "http://172.21.0.1:18080",
        )


class RepositoryTemplateTests(unittest.TestCase):
    """The templates shipped with the repository stay valid."""

    def test_repository_templates_validate(self) -> None:
        from wallfacer.lab.template import package_template_dir, repository_root

        roots = [repository_root() / "templates", package_template_dir()]
        checked = 0
        for root in roots:
            if not root.is_dir():
                continue
            for path in sorted(root.glob("*.yaml")):
                document = json.loads(json.dumps(_read_yaml(path)))
                errors = validate_document(document)
                self.assertEqual(errors, [], f"{path}: {errors}")
                checked += 1
        self.assertGreater(checked, 0, "no template was found to validate")


class LabInitCommandTests(unittest.TestCase):
    """``wallfacer lab init`` seeds a project-local environment document.

    The scaffold resolution reaches for the packaged template directory and the
    repository root. A broken import on that path turns the command into a
    ``NameError`` that no other test would notice, because the builder tests
    never go through the CLI.
    """

    def _workspace(self, root: Path) -> Path:
        workspace = root / "ws"
        workspace.mkdir()
        return workspace

    def test_init_seeds_the_packaged_default_template(self) -> None:
        from wallfacer.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            workspace = self._workspace(Path(tmp))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli_main(["lab", "init", "--workspace", str(workspace)])
            self.assertEqual(code, 0)
            self.assertIn("verification environment written to", out.getvalue())
            self.assertEqual(err.getvalue(), "")
            document = _read_yaml(workspace / "environment.yaml")
            self.assertEqual(document.get("kind"), "VerificationEnvironment")
            target = document.get("spec", {}).get("target", {})
            self.assertEqual(target.get("kind"), "kvm")

    def test_init_resolves_a_repository_relative_template(self) -> None:
        from wallfacer.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            workspace = self._workspace(Path(tmp))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli_main(
                    [
                        "lab",
                        "init",
                        "--workspace",
                        str(workspace),
                        "--template",
                        "templates/juice-shop-container.yaml",
                    ]
                )
            self.assertEqual(code, 0)
            self.assertIn("verification environment written to", out.getvalue())
            self.assertEqual(err.getvalue(), "")
            document = _read_yaml(workspace / "environment.yaml")
            target = document.get("spec", {}).get("target", {})
            self.assertEqual(target.get("kind"), "container")

    def test_init_reports_an_unknown_template(self) -> None:
        from wallfacer.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            workspace = self._workspace(Path(tmp))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli_main(
                    [
                        "lab",
                        "init",
                        "--workspace",
                        str(workspace),
                        "--template",
                        "does-not-exist.yaml",
                    ]
                )
            self.assertEqual(code, 2)
            self.assertIn("does-not-exist.yaml", err.getvalue())
            self.assertFalse((workspace / "environment.yaml").exists())


def _read_yaml(path: Path) -> dict:
    """Parse a YAML document with the repository fallback parser."""
    from wallfacer._yaml_fallback import load_yaml_or_json

    loaded = load_yaml_or_json(path.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {}


if __name__ == "__main__":
    unittest.main()
