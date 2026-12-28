"""FC-M2-POLISH P2a: three gaps found on kind runs, tested at the template level (the real ``helm template``, skipped when helm is not installed) and in the product.

* the image repository may start with ``host[:port]/`` but never carries a tag or a digest;
* ``trust.extraCertificates`` adds one certificate authority to the controller's outbound trust, on top of the system authorities, and is off by default;
* a new state directory gets its documents folder (``docs``, mode 0700) when the controller starts, and an existing one is left alone.

No test reaches a cluster, a registry, a network or a port.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import docs_sync, service

CHART = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "forgecommand"
BUNDLE = "/var/run/forgecommand/trust/ca-bundle.crt"


def run_helm(values: dict | None) -> subprocess.CompletedProcess[str]:
    if shutil.which("helm") is None:
        raise unittest.SkipTest("helm is not installed")
    with tempfile.TemporaryDirectory() as folder:
        arguments = ["helm", "template", "forgecommand", str(CHART)]
        if values is not None:
            path = Path(folder) / "v.json"
            path.write_text(json.dumps(values))
            arguments += ["-f", str(path)]
        return subprocess.run(arguments, capture_output=True, text=True, timeout=120, check=False)


def render(values: dict | None) -> list[dict]:
    done = run_helm(values)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    import yaml  # noqa: PLC0415 - only these tests read the chart's YAML
    return [item for item in yaml.safe_load_all(done.stdout) if item]


def pod_spec(values: dict | None) -> dict:
    (stateful,) = [item for item in render(values) if item["kind"] == "StatefulSet"]
    return stateful["spec"]["template"]["spec"]


class ImageRepositoryTests(unittest.TestCase):
    def images(self, image: dict) -> list[str]:
        spec = pod_spec({"image": image})
        return [item["image"] for item in [*spec["initContainers"], *spec["containers"]]]

    def test_a_registry_host_and_port_in_the_repository_renders_that_image(self) -> None:
        self.assertEqual({"registry.example.test:5000/forgecommand:1.2.3"}, set(self.images({"repository": "registry.example.test:5000/forgecommand", "tag": "1.2.3"})))

    def test_a_registry_host_without_a_port_and_a_path_renders_too(self) -> None:
        self.assertEqual({"registry.example.test/team/forgecommand:1.2.3"}, set(self.images({"repository": "registry.example.test/team/forgecommand", "tag": "1.2.3"})))

    def test_a_plain_repository_still_renders(self) -> None:
        self.assertEqual({"forgecommand:1.2.3"}, set(self.images({"repository": "forgecommand", "tag": "1.2.3"})))

    def test_a_tag_or_a_digest_inside_the_repository_is_refused(self) -> None:
        digest = "sha256:" + "a" * 64
        for repository in ("forgecommand:1.2.3", "registry.example.test:5000/forgecommand:1.2.3", f"forgecommand@{digest}", f"registry.example.test:5000/forgecommand@{digest}",
                           "registry.example.test:port/forgecommand", "registry.example.test:/forgecommand", "forgecommand:5000", "Registry.example.test/forgecommand", "-host/forgecommand", ""):
            with self.subTest(repository):
                done = run_helm({"image": {"repository": repository}})
                self.assertNotEqual(0, done.returncode, repository)
                self.assertIn("repository", done.stderr)


class ExtraCertificateTests(unittest.TestCase):
    ON = {"trust": {"extraCertificates": {"existingSecret": "private-ca"}}}

    def controller(self, spec: dict) -> dict:
        (container,) = spec["containers"]
        return container

    def test_off_by_default_renders_no_extra_mount_env_volume_or_init_container(self) -> None:
        for values in (None, {"trust": {"extraCertificates": {"existingSecret": ""}}}):
            with self.subTest(values):
                spec = pod_spec(values)
                self.assertEqual(["migrate"], [item["name"] for item in spec["initContainers"]])
                self.assertNotIn("SSL_CERT_FILE", {item["name"] for item in self.controller(spec)["env"]})
                self.assertNotIn("trust-bundle", {item["name"] for item in self.controller(spec)["volumeMounts"]})
                self.assertFalse({"trust-input", "trust-bundle"} & {item["name"] for item in spec["volumes"]})

    def test_off_renders_the_same_documents_as_before_with_nothing_trust_related(self) -> None:
        self.assertNotIn("ca-bundle", json.dumps(render(None)))

    def test_on_renders_the_secret_volume_the_init_container_the_empty_dir_and_the_variable(self) -> None:
        spec = pod_spec(self.ON)
        volumes = {item["name"]: item for item in spec["volumes"]}
        self.assertEqual({"secretName": "private-ca", "defaultMode": 0o444, "items": [{"key": "ca.crt", "path": "extra-ca.pem"}]}, volumes["trust-input"]["secret"])
        self.assertEqual({"medium": "Memory", "sizeLimit": "8Mi"}, volumes["trust-bundle"]["emptyDir"])
        init = {item["name"]: item for item in spec["initContainers"]}["trust-bundle"]
        migrate = {item["name"]: item for item in spec["initContainers"]}["migrate"]
        self.assertEqual(migrate["image"], init["image"])
        self.assertEqual(migrate["securityContext"], init["securityContext"])
        self.assertTrue(init["securityContext"]["readOnlyRootFilesystem"] and init["securityContext"]["runAsNonRoot"])
        script = init["args"][0]
        self.assertIn("/etc/ssl/certs/ca-certificates.crt", script)       # the system authorities are copied in, not replaced
        self.assertIn("/etc/forgecommand/trust-input/extra-ca.pem", script)
        self.assertIn("BEGIN CERTIFICATE", script)                        # a file with no certificate stops the pod
        self.assertIn("holds no PEM certificate", script)                 # and says why in its log, not only an exit code
        self.assertIn(BUNDLE, script)
        mounts = {item["name"]: item for item in init["volumeMounts"]}
        self.assertTrue(mounts["trust-input"]["readOnly"])
        self.assertFalse(mounts["trust-bundle"].get("readOnly", False))
        container = self.controller(spec)
        self.assertEqual(BUNDLE, {item["name"]: item for item in container["env"]}["SSL_CERT_FILE"]["value"])
        self.assertEqual({"name": "trust-bundle", "mountPath": "/var/run/forgecommand/trust", "readOnly": True}, {item["name"]: item for item in container["volumeMounts"]}["trust-bundle"])

    def test_the_secret_is_never_created_by_the_chart_and_other_pods_do_not_get_it(self) -> None:
        documents = render({**self.ON, "backup": {"enabled": True}})
        self.assertEqual([], [item for item in documents if item["kind"] == "Secret"])
        for item in documents:
            if item["kind"] in ("CronJob", "Job"):
                self.assertNotIn("private-ca", json.dumps(item))
                self.assertNotIn("SSL_CERT_FILE", json.dumps(item))

    def test_a_chosen_key_is_the_one_projected(self) -> None:
        spec = pod_spec({"trust": {"extraCertificates": {"existingSecret": "private-ca", "key": "root.pem"}}})
        volumes = {item["name"]: item for item in spec["volumes"]}
        self.assertEqual([{"key": "root.pem", "path": "extra-ca.pem"}], volumes["trust-input"]["secret"]["items"])

    def test_a_bad_key_or_secret_name_is_refused(self) -> None:
        for key in ("sub/ca.crt", "/etc/ca.crt", "../ca.crt", "a..b", "..", ".", "", "ca crt", "ca.crt\n"):
            with self.subTest(key):
                done = run_helm({"trust": {"extraCertificates": {"existingSecret": "private-ca", "key": key}}})
                self.assertNotEqual(0, done.returncode, key)
        for name in ("Private CA", "a/b", "../x", "-x"):
            with self.subTest(name):
                self.assertNotEqual(0, run_helm({"trust": {"extraCertificates": {"existingSecret": name}}}).returncode, name)

    def test_an_unknown_trust_value_is_refused(self) -> None:
        self.assertNotEqual(0, run_helm({"trust": {"extraCertificates": {"existingSecret": "x", "inline": "-----BEGIN CERTIFICATE-----"}}}).returncode)
        self.assertNotEqual(0, run_helm({"trust": {"other": True}}).returncode)


class DocumentsFolderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"
        self.state.mkdir()

    def test_a_fresh_state_directory_gets_a_private_documents_folder(self) -> None:
        previous = os.umask(0o000)       # a loose umask must not loosen the folder
        try:
            self.assertTrue(docs_sync.ensure_folder(self.state))
        finally:
            os.umask(previous)
        info = (self.state / "docs").lstat()
        self.assertTrue(stat.S_ISDIR(info.st_mode))
        self.assertEqual(0o700, stat.S_IMODE(info.st_mode))
        self.assertEqual(os.getuid(), info.st_uid)

    def test_an_existing_folder_is_left_exactly_as_it_is(self) -> None:
        (self.state / "docs").mkdir(mode=0o750)
        (self.state / "docs" / "a.md").write_text("# A\n")
        os.chmod(self.state / "docs", 0o750)
        self.assertFalse(docs_sync.ensure_folder(self.state))
        self.assertEqual(0o750, stat.S_IMODE((self.state / "docs").stat().st_mode))
        self.assertEqual("# A\n", (self.state / "docs" / "a.md").read_text())

    def test_a_link_or_a_file_at_that_path_is_not_replaced(self) -> None:
        elsewhere = Path(self.temp.name) / "elsewhere"
        elsewhere.mkdir()
        (self.state / "docs").symlink_to(elsewhere)
        self.assertFalse(docs_sync.ensure_folder(self.state))
        self.assertTrue((self.state / "docs").is_symlink())
        (self.state / "docs").unlink()
        (self.state / "docs").write_text("not a folder")
        self.assertFalse(docs_sync.ensure_folder(self.state))
        self.assertEqual("not a folder", (self.state / "docs").read_text())

    def test_a_folder_that_cannot_be_made_does_not_stop_the_start(self) -> None:
        self.assertFalse(docs_sync.ensure_folder(self.state / "missing" / "deeper"))
        self.assertFalse((self.state / "missing").exists())

    def test_serve_makes_the_folder_once_it_holds_the_lock_and_before_the_loop(self) -> None:
        controller = mock.Mock()
        controller.db.path = str(self.state / "controller.sqlite3")
        lock = mock.Mock()
        seen: list[bool] = []
        with mock.patch.object(service, "_serve_loop", side_effect=lambda *a, **k: seen.append((self.state / "docs").is_dir())):
            service.serve(controller, controller_lock=lock)
        self.assertEqual([True], seen)
        lock.release.assert_called_once_with()
        self.assertEqual(0o700, stat.S_IMODE((self.state / "docs").stat().st_mode))


class ListenerHostAndProbeTests(unittest.TestCase):
    def listener(self, hosts: list[str] | None) -> dict:
        values: dict = {"listener": {"enabled": True, "tokenStore": {"existingSecret": "tokens"}}}
        if hosts is not None:
            values["listener"]["allowHosts"] = hosts
        return values

    def args(self, values: dict) -> list[str]:
        return pod_spec(values)["containers"][0]["args"]

    def test_token_store_is_not_in_values_but_an_old_value_still_validates(self) -> None:
        self.assertNotIn("tokenStore", (CHART / "values.yaml").read_text(encoding="utf-8"))
        self.assertIn("tokenStore", json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))["properties"]["listener"]["properties"])
        self.assertTrue(self.args(self.listener(None)))

    def test_startup_probe_has_a_ten_second_timeout(self) -> None:
        self.assertEqual(10, pod_spec(None)["containers"][0]["startupProbe"]["timeoutSeconds"])

    def test_allow_hosts_renders_one_repeated_argument_each(self) -> None:
        args = self.args(self.listener(["localhost:18766", "ops.example.test:9000"]))
        pairs = [args[i + 1] for i, a in enumerate(args) if a == "--api-allow-host"]
        self.assertEqual(["localhost:18766", "ops.example.test:9000"], pairs)

    def test_default_renders_no_allow_host(self) -> None:
        self.assertNotIn("--api-allow-host", self.args(self.listener(None)))

    def test_schema_refuses_a_bad_item(self) -> None:
        if shutil.which("helm") is None:
            self.skipTest("helm is not installed")
        for bad in ("http://localhost:1", "localhost:1/x", "bad host:1", "*:1", "*.example.test:1"):      # a bare host ("localhost") is allowed since a27ba603 (L-SEC-a2)
            with self.subTest(bad=bad):
                self.assertNotEqual(0, run_helm(self.listener([bad])).returncode)


if __name__ == "__main__":
    unittest.main()


class JobFallbackDigestTests(unittest.TestCase):
    """P8-04 b1a-2b: the check Jobs run only a digest-pinned image, so the chart refuses to render without one."""
    FALLBACK = {"enabled": True}

    def values(self, fallback: dict | None = None, **top) -> dict:
        return {"verification": {"jobFallback": {**self.FALLBACK, **(fallback or {})}}, "networkPolicy": {"enabled": True}, **top}

    def test_the_fallback_without_a_digest_is_refused_with_the_real_keys(self) -> None:
        done = run_helm(self.values())
        self.assertNotEqual(0, done.returncode)
        self.assertIn("image.digest", done.stderr)
        self.assertIn("verification.jobFallback.image", done.stderr)
        self.assertNotEqual(0, run_helm(self.values({"image": "registry.example.test/c:tag"})).returncode)
        self.assertNotEqual(0, run_helm(self.values({"image": "registry.example.test/c@sha256:" + "A" * 64})).returncode)

    def test_either_key_makes_it_render(self) -> None:
        digest = "sha256:" + "a" * 64
        self.assertEqual(0, run_helm(self.values(None, image={"digest": digest})).returncode)
        self.assertEqual(0, run_helm(self.values({"image": "registry.example.test/c:t@" + digest})).returncode)

    def test_a_tag_only_fallback_image_is_refused_even_with_image_digest(self) -> None:
        digest = "sha256:" + "a" * 64
        done = run_helm(self.values({"image": "registry.example.test/c:tag"}, image={"digest": digest}))
        self.assertNotEqual(0, done.returncode)
        self.assertIn("verification.jobFallback.image", done.stderr)

    def test_the_fallback_off_needs_no_digest(self) -> None:
        self.assertEqual(0, run_helm({}).returncode)
