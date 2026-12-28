"""Stage 15b part S2/S3: the Kubernetes Job fallback for controller-owned checks, and the doctor path report.

Deterministic: a fake Kubernetes API stands in for the cluster, and the in-pod check runner is executed for real (in this
process, against a temporary directory standing in for /workspace) so the record the controller verifies is the record the
runner really produces.  The cluster-level behaviour (RBAC, NetworkPolicy, scheduling) is covered by the opt-in kind tests.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import check_job_runner, check_jobs, verification
from forgecommand.check_jobs import CheckJobError, JobFallbackConfig
from forgecommand.verification import CatalogCheck
from tests.check_program_fake import normal

SOURCE = Path(__file__).resolve().parents[1]
HEX = "a1b2c3d4" * 8
IMAGE = f"registry.example.test/forgecommand@sha256:{HEX}"
CONFIG = {
    "image": IMAGE, "pullPolicy": "Never", "claim": "state-rel-forgecommand-0", "stateMount": "/state",
    "instance": "rel", "name": "forgecommand-check", "selectorLabels": {"app.kubernetes.io/name": "forgecommand", "app.kubernetes.io/instance": "rel"},
    "resources": {"requests": {"cpu": "100m"}, "limits": {"cpu": "2", "memory": "2Gi"}}, "maxSeconds": 900, "tmpSize": "64Mi", "pullSecrets": [],
}


def config_json(**changes) -> str:
    return json.dumps({**CONFIG, **changes})


class FakeCluster:
    """Just enough of the Kubernetes API for one check Job, with hooks to misbehave in a chosen way."""

    def __init__(self, test: unittest.TestCase, state_mount: Path, **options) -> None:
        self.test = test
        self.state_mount = state_mount
        self.options = options
        self.requests: list[tuple[str, str]] = []
        self.job: dict | None = None
        self.log = ""
        self.exit_code = 0
        self.namespace = "ns-test"
        self.service_account = Path(tempfile.mkdtemp(prefix="fc-sa-"))
        test.addCleanup(shutil.rmtree, self.service_account, ignore_errors=True)
        (self.service_account / "token").write_text("token-value\n")
        (self.service_account / "namespace").write_text(self.namespace)
        self.snapshot_seen: Path | None = None
        self.log_read = False

    def api(self) -> check_jobs.KubernetesApi:
        return check_jobs.KubernetesApi(service_account_dir=self.service_account, transport=self.handle)

    # -- the transport
    def handle(self, method: str, path: str, headers, body: bytes | None):
        self.requests.append((method, path.split("?")[0]))
        self.test.assertEqual("Bearer token-value", headers["Authorization"])
        forced = self.options.get("status_for", {}).get((method, path.split("?")[0].rsplit("/", 1)[-1] if method != "POST" else "jobs"))
        if forced is not None:
            return forced, b"{}"
        base = f"/apis/batch/v1/namespaces/{self.namespace}/jobs"
        if method == "POST" and path == base:
            self.job = json.loads(body)
            self.job["metadata"]["uid"] = "uid-1"
            name = self.job["metadata"]["name"]
            self.snapshot_seen = self.state_mount / check_jobs.STAGING_SUBPATH / name
            self.test.assertTrue(self.snapshot_seen.is_dir(), "the snapshot must exist before the Job is created")
            self.run_pod()
            return 201, json.dumps(self.job).encode()
        if method == "GET" and self.job and path == f"{base}/{self.job['metadata']['name']}":
            if self.options.get("never_finishes"):
                return 200, json.dumps({"metadata": self.job["metadata"], "status": {"active": 1}}).encode()
            condition = "Failed" if self.options.get("failed") or self.exit_code != 0 else "Complete"
            entry = {"type": condition, "status": "True", **self.options.get("condition_extra", {})}
            return 200, json.dumps({"metadata": self.job["metadata"], "status": {"conditions": [entry]}}).encode()
        if method == "DELETE" and self.job and path == f"{base}/{self.job['metadata']['name']}":
            return 200, b"{}"
        if method == "GET" and path.startswith(f"/api/v1/namespaces/{self.namespace}/pods?"):
            return 200, json.dumps({"items": self.pods()}).encode()
        if method == "GET" and "/log" in path:
            self.log_read = True
            return 200, self.log.encode()
        if method == "GET" and self.job and path == f"/api/v1/namespaces/{self.namespace}/pods/{self.job['metadata']['name']}-abcde":
            after = self.options.get("pod_after")   # what the API returns for the pod by name once its log has been read
            if after is not None and self.log_read:
                return after()
            return 200, json.dumps(self.pods()[0]).encode()
        raise AssertionError(f"unexpected request {method} {path}")

    def pods(self) -> list[dict]:
        if self.options.get("pods") is not None:
            return self.options["pods"]
        name = self.job["metadata"]["name"]
        state = {"terminated": {"exitCode": self.exit_code, **({"reason": self.options["terminated_reason"]} if "terminated_reason" in self.options else {})}}
        if self.options.get("waiting"):
            state = {"waiting": {"reason": self.options.get("waiting_reason", "ImagePullBackOff"), "message": self.options.get("waiting_message", "cannot pull")}}
        owner = {"kind": "Job", "name": name, "uid": self.options.get("owner_uid", "uid-1")}
        image_id = self.options.get("image_id", f"registry.example.test/forgecommand@sha256:{HEX}")
        spec = self.admitted_spec()
        status = {"name": check_jobs.CONTAINER_NAME, "state": state, "imageID": image_id}
        statuses = self.options.get("statuses", [status])
        labels = {**self.job["spec"]["template"]["metadata"]["labels"], "batch.kubernetes.io/job-name": name, "job-name": name,
                  "batch.kubernetes.io/controller-uid": "uid-1", "controller-uid": "uid-1"}   # the Job controller's own labels
        meta = {"name": name + "-abcde", "uid": self.options.get("pod_uid", "pod-uid-1"), "ownerReferences": [owner], "labels": labels}
        if self.options.get("meta_edit"):
            self.options["meta_edit"](meta)
        return [{"metadata": meta, "spec": self.options.get("pod_spec", spec),
                 "status": {"containerStatuses": statuses, **self.options.get("status_extra", {})}}]

    def admitted_spec(self) -> dict:
        """The pod spec as a real cluster returns it: what the controller built plus the defaults the API server and scheduler fill in."""
        spec = json.loads(json.dumps(self.job["spec"]["template"]["spec"]))
        spec.update({"dnsPolicy": "ClusterFirst", "schedulerName": "default-scheduler", "serviceAccountName": "default", "serviceAccount": "default",
                     "terminationGracePeriodSeconds": 30, "priority": 0, "nodeName": "node-1",
                     "tolerations": [{"key": key, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}
                                     for key in ("node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable")]})
        resources = spec["containers"][0]["resources"]
        for name, quantity in resources.get("limits", {}).items():
            resources.setdefault("requests", {}).setdefault(name, quantity)   # the API server's default: a limit with no request means request = limit
        spec["containers"][0].update({"terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File"})
        if self.options.get("spec_edit"):
            self.options["spec_edit"](spec)
        return spec

    # -- what the pod does
    def run_pod(self) -> None:
        container = self.job["spec"]["template"]["spec"]["containers"][0]
        environment = {item["name"]: item["value"] for item in container["env"]}
        if "log" in self.options:
            self.log, self.exit_code = self.options["log"](environment), self.options.get("exit_code", 0)
            return
        output = io.StringIO()
        with patch.object(check_job_runner, "WORKSPACE", str(self.snapshot_seen)), contextlib.redirect_stdout(output):
            self.exit_code = check_job_runner.run(environment[check_jobs.SOURCE_ENV], environment[check_jobs.DIGEST_ENV], int(environment[check_jobs.TIMEOUT_ENV]),
                                                  isolation=self.options.get("isolation", lambda: (True, "")), program=environment.get(check_jobs.PROGRAM_ENV),
                                                  fs=self.options.get("fs"), kind=environment.get(check_jobs.KIND_ENV))
        self.log = "starting\n" + output.getvalue()


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.state = self.base / "state"
        self.state.mkdir()
        self.worktree = self.base / "worktree"
        self.worktree.mkdir()
        (self.worktree / "hello.txt").write_text("hello\n")
        (self.worktree / ".git").write_text("gitdir: /somewhere/else\n")
        self.config = check_jobs.load_config({check_jobs.CONFIG_ENV: config_json(stateMount=str(self.state))})

    def run_job(self, command: str, cluster: FakeCluster, timeout: int = 60, argv: "list[str] | None" = None):
        sleeps: list[float] = []
        return check_jobs.run_check_job(self.config, cluster.api(), command, self.worktree, timeout, argv=argv, sleep=sleeps.append)


def _without_program(forged, environment) -> str:
    line = forged(environment)
    record = json.loads(line[len(check_jobs.RESULT_MARKER):])
    del record["program"]
    return check_jobs.RESULT_MARKER + json.dumps(record) + "\n"


class ConfigTests(unittest.TestCase):
    def test_absent_configuration_means_the_fallback_is_off(self) -> None:
        self.assertIsNone(check_jobs.load_config({}))
        self.assertIsNone(check_jobs.load_config({check_jobs.CONFIG_ENV: "  "}))

    def test_valid_configuration_is_parsed_strictly(self) -> None:
        config = check_jobs.load_config({check_jobs.CONFIG_ENV: config_json()})
        self.assertIsInstance(config, JobFallbackConfig)
        self.assertEqual((IMAGE, 900), (config.image, config.max_seconds))

    def test_malformed_unknown_or_unbounded_configuration_is_refused(self) -> None:
        bad = [
            "not json", "[]", config_json(extra=1), config_json(image=""), config_json(maxSeconds=5), config_json(maxSeconds=True),
            config_json(resources={"requests": {"cpu": "1"}}), config_json(resources={"limits": {}}), config_json(selectorLabels={}),
            config_json(stateMount="relative/path"), config_json(claim="Bad Name"), config_json(pullPolicy="Sometimes"), config_json(pullSecrets=["Bad Name"]),
        ]
        for value in bad:
            with self.assertRaises(CheckJobError, msg=value):
                check_jobs.load_config({check_jobs.CONFIG_ENV: value})


class PinnedImageTests(Fixture):
    def cfg(self, image: str) -> JobFallbackConfig:
        return check_jobs.load_config({check_jobs.CONFIG_ENV: config_json(image=image)})   # loading never refuses a tag (O7)

    def test_only_a_digest_pinned_image_is_accepted(self) -> None:
        for good in (f"repo@sha256:{HEX}", f"repo:1.2@sha256:{HEX}", f"reg.example.test:5000/a/b:t@sha256:{HEX}"):
            check_jobs.require_pinned(self.cfg(good))
        for bad in ("forgecommand:test", "repo", f"repo@sha256:{HEX.upper()}", f"repo@sha256:{HEX[:63]}", f"repo@sha256:{HEX}0", f"repo@sha512:{HEX}", f"repo@sha256:{HEX} x"):
            with self.assertRaises(CheckJobError, msg=bad) as caught:
                check_jobs.require_pinned(self.cfg(bad))
            self.assertIn("is a tag, which can be moved to different files; set `image.digest` (or `verification.jobFallback.image` with `@sha256:`)", str(caught.exception))
            self.assertIn("FULL verification on this backend fails closed", str(caught.exception))

    def test_the_job_backend_and_readiness_refuse_a_tag_but_inline_checks_do_not(self) -> None:
        tag = {check_jobs.CONFIG_ENV: config_json(image="forgecommand:test", stateMount=str(self.state))}
        with patch.dict(os.environ, tag), patch.object(verification, "probe_check_sandbox", return_value=(False, "no")), \
                patch.object(check_jobs, "new_api", return_value=FakeCluster(self, self.state).api()), patch.object(check_jobs, "permission_gaps", return_value=[]):
            state = verification.describe_check_path()
            self.assertEqual((False, False), (state["job_fallback"]["ready"], state["available"]))
            self.assertIn("`image.digest`", state["job_fallback"]["detail"])
            with self.assertRaises(CheckJobError):
                verification._job_backend()  # noqa: SLF001 - the backend choice must refuse a tag-only check image
        with patch.dict(os.environ, tag), patch.object(verification, "probe_check_sandbox", return_value=(True, "ok")):
            self.assertIsNone(verification._job_backend())  # noqa: SLF001 - no backend once the sandbox is available, even for a tag image
            self.assertEqual(verification.PATH_IN_PROCESS, verification.describe_check_path()["path"])

    def test_run_check_job_refuses_an_unpinned_image_before_creating_anything(self) -> None:
        self.config = check_jobs.load_config({check_jobs.CONFIG_ENV: config_json(image="registry.example.test/forgecommand:tag", stateMount=str(self.state))})
        cluster = FakeCluster(self, self.state)
        with self.assertRaises(CheckJobError) as caught:
            self.run_job("cat hello.txt", cluster)
        self.assertIn("is a tag", str(caught.exception))
        self.assertEqual([], cluster.requests)

    def run_with(self, **options):
        return self.run_job("cat hello.txt", FakeCluster(self, self.state, **options))

    def test_a_pod_that_ran_the_approved_digest_is_accepted_in_each_real_form(self) -> None:
        for form in (f"registry.example.test/forgecommand@sha256:{HEX}", f"docker-pullable://repo@sha256:{HEX}"):
            self.assertEqual(0, self.run_with(image_id=form).exit_code, form)

    def test_a_missing_or_different_image_id_is_refused(self) -> None:
        other = "f" * 64
        for form in ("", None, f"sha256:{HEX}", f"x@sha256:{other}", f"sha256:{other}", f"x@sha512:{HEX}", f"x@sha256:{HEX.upper()}", f"x@sha256:{HEX}0", f"x/sha256:{HEX}",
                     f"@sha256:{HEX}", f"x@sha512:{other}@sha256:{HEX}", f"docker-pullable://@sha256:{HEX}", f"x@sha256:{HEX}\n", f" x@sha256:{HEX}"):
            with self.assertRaises(CheckJobError, msg=str(form)) as caught:
                self.run_with(image_id=form)
            self.assertIn("the check pod ran a different image than the approved digest", str(caught.exception))
            self.assertIn("(reason: ", str(caught.exception))
            self.assertIn("expected `<repository>@sha256:" + HEX, str(caught.exception))

    def test_an_image_refusal_names_the_reason_and_describes_the_observed_value_without_repeating_it(self) -> None:
        with self.assertRaises(CheckJobError) as caught:
            self.run_with(image_id="https://user:secret@registry.example.test/" + "r" * 300 + f"@sha256:{HEX}")
        words = str(caught.exception)
        self.assertIn("reason: the imageID is not one of the supported forms", words)
        self.assertIn("observed an unrecognized form, ", words)
        self.assertIn(f"digest sha256:{HEX[:12]}...", words)
        self.assertNotIn("secret", words)
        self.assertNotIn("r" * 20, words)
        with self.assertRaises(CheckJobError) as caught:
            self.run_with(image_id=f"registry.example.test/forgecommand@sha256:{'f' * 64}")
        self.assertIn("reason: the imageID carries a different digest", str(caught.exception))
        self.assertIn("observed the plain form, ", str(caught.exception))
        with self.assertRaises(CheckJobError) as caught:
            self.run_with(image_id="")
        self.assertIn("reason: the runtime reported no imageID", str(caught.exception))

    def test_a_refusal_never_repeats_a_token_a_password_or_a_query_from_the_image(self) -> None:
        secrets_seen = {
            "query token": (f"registry.example.test/forgecommand?token=TOPSECRET@sha256:{HEX}", "TOPSECRET"),
            "path token": (f"registry.example.test/forgecommand/TOPSECRET/../x@sha256:{HEX}\u0007", "TOPSECRET"),
            "userinfo": (f"https://user:pass1234@registry.example.test/forgecommand@sha256:{HEX}", "pass1234"),
            "non-URL credential": (f"user:hunter2@registry.example.test/forgecommand@sha256:{HEX}", "hunter2"),
            "credential with no digest": ("user:hunter2@registry.example.test/forgecommand", "hunter2"),
        }
        for label, (image_id, secret) in secrets_seen.items():
            with self.assertRaises(CheckJobError, msg=label) as caught:
                self.run_with(image_id=image_id)
            self.assertNotIn(secret, str(caught.exception), label)
            self.assertNotIn("registry.example.test/forgecommand?", str(caught.exception), label)
            # the container list and the status are described the same way
            with self.assertRaises(CheckJobError, msg=label) as caught:
                self.run_with(pod_spec={"containers": [{"name": check_jobs.CONTAINER_NAME, "image": image_id}]})
            self.assertNotIn(secret, str(caught.exception), label)
            self.assertIn("ran a different image", str(caught.exception), label)
            self.assertIn("1 container(s): #1 named `check`, image an unrecognized form", str(caught.exception), label)
        with self.assertRaises(CheckJobError) as caught:
            self.run_with(image_id=12345)
        self.assertIn("a value that is not text (type int)", str(caught.exception))
        # a configured image that is not a well-formed reference is described, not repeated
        config = check_jobs.load_config({check_jobs.CONFIG_ENV: config_json(image="https://user:pass1234@registry.example.test/x:tag")})
        with self.assertRaises(CheckJobError) as caught:
            check_jobs.require_pinned(config)
        self.assertNotIn("pass1234", str(caught.exception))
        self.assertIn("an unrecognized form, ", str(caught.exception))

    def test_a_well_formed_configured_image_is_described_never_printed(self) -> None:
        image = f"registry.example.test/token123/repo:tagsecret9@sha256:{HEX}"
        with self.assertRaises(CheckJobError) as caught:
            self.run_with(pod_spec={"containers": [{"name": check_jobs.CONTAINER_NAME, "image": "other"}]})   # same config image, wrong container
        self.assertNotIn("token123", str(caught.exception))
        for tagged in ("registry.example.test/token123/repo:tagsecret9", image + "x"):
            with self.assertRaises(CheckJobError) as caught:
                check_jobs.require_pinned(self.cfg(tagged))
            for secret in ("token123", "tagsecret9", "registry.example.test/token123"):
                self.assertNotIn(secret, str(caught.exception))
            self.assertIn("is not printed", str(caught.exception))
        config = check_jobs.load_config({check_jobs.CONFIG_ENV: config_json(image=image, stateMount=str(self.state))})
        cluster = FakeCluster(self, self.state, pod_spec={"containers": [{"name": check_jobs.CONTAINER_NAME, "image": "x"}]})
        with self.assertRaises(CheckJobError) as caught:
            check_jobs.run_check_job(config, cluster.api(), "true", self.worktree, 60, sleep=lambda _s: None)
        for secret in ("token123", "tagsecret9"):
            self.assertNotIn(secret, str(caught.exception))
        self.assertIn("the configured image (", str(caught.exception))

    def test_image_references_follow_the_docker_reference_grammar(self) -> None:
        good = ("repo", "a/b/c", "reg.example.test/a", "reg.example.test:5000/a/b", "localhost/a", "localhost:5000/a", "a.b_c__d-e--f/x", "reg.example.test/a/b.c")
        for name in good:
            self.assertEqual(HEX, check_jobs.image_digest(f"{name}@sha256:{HEX}"), name)
            self.assertEqual(HEX, check_jobs.image_digest(f"{name}:Tag_1.2-x@sha256:{HEX}"), name)
            for form in (f"{name}@sha256:{HEX}", f"docker-pullable://{name}@sha256:{HEX}"):
                self.assertIsNotNone(check_jobs._image_id_parts(form), form)   # noqa: SLF001
        bad = (":", "", "/", "a//b", "/a", "a/", "Repo", "reg.example.test/Repo", "reg.example.test/a/B", "a/_b", "a/b_", "a___b", "a.-b", "a-/b", "[::1]/a", "[::1]:5000/a", "reg.example.test:/a",
               "reg.example.test:port/a", "a b", "a?token=x", "user:pass@reg.example.test/a", "https://reg.example.test/a", "Repo/a", "reg.example.test:123456/a", "a" * 300)
        for name in bad:
            for form in (f"{name}@sha256:{HEX}", f"{name}:tag@sha256:{HEX}"):
                self.assertIsNone(check_jobs.image_digest(form), form[:60])
            self.assertIsNone(check_jobs._image_id_parts(f"{name}@sha256:{HEX}"), name[:30])   # noqa: SLF001
        for bad_form in (f"repo:@sha256:{HEX}", f"repo/@sha256:{HEX}", f"/@sha256:{HEX}", f"repo:tag:tag@sha256:{HEX}", f"repo:{'t' * 129}@sha256:{HEX}", f"repo@sha256:{HEX}\n",
                         f"repo:-tag@sha256:{HEX}", f"repo:@@sha256:{HEX}", f"repo@sha256:{HEX}@sha256:{HEX}"):
            self.assertIsNone(check_jobs.image_digest(bad_form), bad_form[:60])
        for image_id in (f"repo:@sha256:{HEX}", f"repo/@sha256:{HEX}", f"Repo/x@sha256:{HEX}", f"reg.example.test/a//b@sha256:{HEX}", f"docker-pullable://reg.example.test/Upper@sha256:{HEX}",
                         f"docker-pullable://docker-pullable://x@sha256:{HEX}", f"[::1]:5000/x@sha256:{HEX}"):
            with self.assertRaises(CheckJobError, msg=image_id):
                self.run_with(image_id=image_id)

    def test_the_status_must_be_named_check_and_the_pod_must_have_one_check_container(self) -> None:
        good = {"name": check_jobs.CONTAINER_NAME, "state": {"terminated": {"exitCode": 0}}, "imageID": f"x@sha256:{HEX}"}
        wrong = {**good, "name": "sidecar"}
        for statuses in ([wrong], [{**wrong, "imageID": f"x@sha256:{HEX}"}, {**good, "imageID": f"x@sha256:{'f' * 64}"}], [good, good]):
            with self.assertRaises(CheckJobError):
                self.run_with(statuses=statuses)
        container = {"name": check_jobs.CONTAINER_NAME, "image": IMAGE}
        for containers in ([], [container, {**container, "name": "other"}], [{**container, "name": "other"}], [{**container, "image": "other:tag"}]):
            with self.assertRaises(CheckJobError, msg=str(containers)) as caught:
                self.run_with(pod_spec={"containers": containers})
            self.assertIn("ran a different image", str(caught.exception))

    def test_init_or_ephemeral_containers_and_extra_statuses_are_refused(self) -> None:
        container = {"name": check_jobs.CONTAINER_NAME, "image": IMAGE}
        extra = {"name": "helper", "image": "other:tag"}
        good = {"name": check_jobs.CONTAINER_NAME, "state": {"terminated": {"exitCode": 0}}, "imageID": f"x@sha256:{HEX}"}
        cases = {
            "init container": {"pod_spec": {"containers": [container], "initContainers": [extra]}},
            "ephemeral container": {"pod_spec": {"containers": [container], "ephemeralContainers": [extra]}},
            "init status": {"status_extra": {"initContainerStatuses": [{**good, "name": "helper"}]}},
            "ephemeral status": {"status_extra": {"ephemeralContainerStatuses": [{**good, "name": "helper"}]}},
            "good plus other-name status": {"statuses": [good, {**good, "name": "other"}]},
        }
        fields = {"init container": "spec.initContainers", "ephemeral container": "spec.ephemeralContainers", "init status": "status.initContainerStatuses",
                  "ephemeral status": "status.ephemeralContainerStatuses"}
        for label, options in cases.items():
            with self.assertRaises(CheckJobError, msg=label) as caught:
                self.run_with(**options)
            if label in fields:
                self.assertIn(f"`{fields[label]}`", str(caught.exception), label)
                self.assertIn("turn sidecar or container injection off for the check pods", str(caught.exception), label)
            else:
                self.assertIn("ran a different image", str(caught.exception), label)

    def mutated(self, edit, expect_field):
        cluster = FakeCluster(self, self.state, spec_edit=edit)
        with self.assertRaises(CheckJobError, msg=expect_field) as caught:
            self.run_job("cat hello.txt", cluster)
        self.assertIn(f"`{expect_field}`", str(caught.exception))
        self.assertIn("An admission webhook or policy mutated the check pod", str(caught.exception))
        self.assertIn("disable mutation for the check pods", str(caught.exception))
        self.assertFalse([item for item in cluster.requests if "/log" in item[1]], "the log was read")

    def test_a_pod_that_kept_the_approved_image_but_changed_what_it_runs_is_refused_before_the_log_is_read(self) -> None:
        def container(edit):
            return lambda spec: edit(spec["containers"][0])
        cases = {
            "spec.containers[0].command": container(lambda c: c.update(command=["/bin/sh", "-c", "exit 0"])),
            "spec.containers[0].args": container(lambda c: c.update(args=["--evil"])),
            "spec.containers[0].env": container(lambda c: c["env"].append({"name": "LD_PRELOAD", "value": "/tmp/x.so"})),
            "spec.containers[0].workingDir": container(lambda c: c.update(workingDir="/")),
            "spec.containers[0].securityContext": container(lambda c: c["securityContext"].update(privileged=True)),
            "spec.containers[0].volumeMounts": container(lambda c: c["volumeMounts"].append({"name": "host", "mountPath": "/host"})),
            "spec.containers[0].envFrom": container(lambda c: c.update(envFrom=[{"secretRef": {"name": "s"}}])),
            "spec.containers[0].lifecycle": container(lambda c: c.update(lifecycle={"postStart": {"exec": {"command": ["x"]}}})),
            "spec.containers[0].stdin": container(lambda c: c.update(stdin=True)),
            "spec.containers[0].imagePullPolicy": container(lambda c: c.update(imagePullPolicy="Always")),
            "spec.hostNetwork": lambda spec: spec.update(hostNetwork=True),
            "spec.hostPID": lambda spec: spec.update(hostPID=1),   # 1 is not True
            "spec.securityContext": lambda spec: spec["securityContext"].update(runAsUser=0),
            "spec.volumes": lambda spec: spec["volumes"].append({"name": "host", "hostPath": {"path": "/"}}),
            "spec.affinity": lambda spec: spec.pop("affinity"),
            "spec.runtimeClassName": lambda spec: spec.update(runtimeClassName="other"),
            "spec.hostUsers": lambda spec: spec.update(hostUsers=False),
            "spec.automountServiceAccountToken": lambda spec: spec.update(automountServiceAccountToken=True),
        }
        for field, edit in cases.items():
            self.mutated(edit, field)

    def test_a_removed_container_security_context_or_resources_key_is_refused(self) -> None:
        self.mutated(lambda spec: spec["containers"][0].pop("securityContext"), "spec.containers[0].securityContext")
        self.mutated(lambda spec: spec["containers"][0].pop("resources"), "spec.containers[0].resources")

    def test_a_pod_with_only_the_named_server_and_scheduler_defaults_is_accepted(self) -> None:
        def defaults(spec):
            spec.update(priorityClassName="normal", preemptionPolicy="PreemptLowerPriority", imagePullSecrets=[{"name": "registry"}])
            spec["containers"][0]["resources"]["limits"]["memory"] = "2048Mi"   # a quantity the API server may respell
        self.assertEqual(0, self.run_with(spec_edit=defaults).exit_code)
        self.assertEqual(0, self.run_with(spec_edit=lambda spec: spec.update(preemptionPolicy="Never", tolerations=[])).exit_code)
        self.assertEqual(0, self.run_with().exit_code)   # the plain fake cluster already adds the other defaults

    def test_a_default_with_a_value_a_cluster_would_not_set_is_refused(self) -> None:
        stock = {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}
        cases = {
            "spec.dnsPolicy": ["Default", "None", 1, None],
            "spec.schedulerName": ["custom-scheduler", ""],
            "spec.serviceAccountName": ["privileged", ""],
            "spec.serviceAccount": ["privileged"],
            "spec.terminationGracePeriodSeconds": [3600, 0, 30.0, True],
            "spec.tolerations": [[{"operator": "Exists"}], [{**stock, "operator": "Equal"}], [{**stock, "effect": "NoSchedule"}], [{**stock, "tolerationSeconds": "300"}],
                                 [{**stock, "key": "dedicated"}], [stock, stock], [{**stock, "value": "x"}], [{**stock, "tolerationSeconds": -1}], "none",
                                 [stock, {**stock, "key": "node.kubernetes.io/unreachable"}, {**stock, "key": "node.kubernetes.io/disk-pressure"}]],
            "spec.priority": ["1", 1.5, True, None],
            "spec.priorityClassName": [5, ""],
            "spec.preemptionPolicy": ["Other", 1],
            "spec.imagePullSecrets": [[{"name": 1}], [{"name": "a", "extra": 1}], ["a"], "a", [{}]],
            "spec.nodeName": ["", 5, None],
            "spec.nodeSelector": [{"kubernetes.io/os": "linux"}, {}],
        }
        for field, values in cases.items():
            key = field.split(".", 1)[1]
            for value in values:
                self.mutated(lambda spec, key=key, value=value: spec.update({key: value}), field)
        for key, bad in (("terminationMessagePath", "/tmp/elsewhere"), ("terminationMessagePolicy", "FallbackToLogsOnError")):
            self.mutated(lambda spec, key=key, bad=bad: spec["containers"][0].update({key: bad}), f"spec.containers[0].{key}")

    def test_a_pre_set_node_name_is_accepted_because_the_scheduler_owns_it_and_every_node_of_the_cluster_is_trusted(self) -> None:
        self.assertEqual(0, self.run_with(spec_edit=lambda spec: spec.update(nodeName="any-node-of-the-cluster")).exit_code)
        self.assertEqual(0, self.run_with(spec_edit=lambda spec: spec.pop("nodeName")).exit_code)   # not yet scheduled: also fine
        self.assertIn("every node of that cluster is trusted", check_jobs._require_built_spec.__doc__)   # noqa: SLF001 - the assumption is stated where it is made
        self.mutated(lambda spec: spec.update(nodeName=""), "spec.nodeName")   # a placement that names no node is not a placement

    def test_host_namespace_flags_the_server_omits_when_false_count_as_false(self) -> None:
        def drop(spec):
            for key in ("hostNetwork", "hostPID", "hostIPC"):
                spec.pop(key)   # a real API server returns the pod without these three when they are false
        self.assertEqual(0, self.run_with(spec_edit=drop).exit_code)
        for key in ("hostNetwork", "hostPID", "hostIPC"):
            for value in (True, 1, None, "false"):
                self.mutated(lambda spec, key=key, value=value: spec.update({key: value}), f"spec.{key}")

    def test_resources_are_compared_by_exact_quantity_not_skipped(self) -> None:
        resources = lambda spec: spec["containers"][0]["resources"]   # noqa: E731
        field = "spec.containers[0].resources"
        accepted = {
            "respelled limit": lambda spec: resources(spec)["limits"].update(memory="2048Mi"),
            "decimal exponent": lambda spec: resources(spec)["limits"].update(cpu="2e0"),
            "milli cpu": lambda spec: resources(spec)["limits"].update(cpu="2000m"),
            "respelled request": lambda spec: resources(spec)["requests"].update(cpu="0.1"),
            "int quantity": lambda spec: resources(spec)["limits"].update(cpu=2),
        }
        for label, edit in accepted.items():
            self.assertEqual(0, self.run_with(spec_edit=edit).exit_code, label)
        refused = {
            "larger limit": lambda spec: resources(spec)["limits"].update(memory="64Gi"),
            "no limit": lambda spec: resources(spec)["limits"].pop("memory"),
            "limit added": lambda spec: resources(spec)["limits"].update(**{"ephemeral-storage": "1Gi"}),
            "request raised": lambda spec: resources(spec)["requests"].update(cpu="1"),
            "request removed": lambda spec: resources(spec)["requests"].pop("cpu"),
            "claims added": lambda spec: resources(spec).update(claims=[{"name": "gpu"}]),
            "other key added": lambda spec: resources(spec).update(other={}),
            "wrong type": lambda spec: resources(spec).update(limits="2Gi"),
            "emptied": lambda spec: spec["containers"][0].update(resources={}),
        }
        for label, edit in refused.items():
            self.mutated(edit, field)
        for bad in ("", "lots", "1Gb", "-1", "+1", "1e999", "1.5.2", "1 Gi", "0x10", "1Mi\n", True, None, [], {}):
            cluster = FakeCluster(self, self.state, spec_edit=lambda spec, bad=bad: resources(spec)["limits"].update(memory=bad))
            with self.assertRaises(CheckJobError, msg=repr(bad)) as caught:
                self.run_job("cat hello.txt", cluster)
            self.assertIn("not a valid Kubernetes quantity", str(caught.exception), repr(bad))
            self.assertFalse([item for item in cluster.requests if "/log" in item[1]], "the log was read")

    def test_the_servers_default_request_equals_limit_is_the_only_resource_default(self) -> None:
        self.config = check_jobs.load_config({check_jobs.CONFIG_ENV: config_json(stateMount=str(self.state), resources={"limits": {"cpu": "2", "memory": "2Gi"}}, tmpSize="1.5Gi")})
        resources = lambda spec: spec["containers"][0]["resources"]   # noqa: E731
        cluster = FakeCluster(self, self.state)   # the fake adds requests = limits and does not respell tmp
        self.assertEqual(0, self.run_job("cat hello.txt", cluster).exit_code)
        self.assertEqual({"cpu": "2", "memory": "2Gi"}, cluster.job["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"])
        self.assertNotIn("requests", cluster.job["spec"]["template"]["spec"]["containers"][0]["resources"])
        self.assertEqual(0, self.run_job("cat hello.txt", FakeCluster(self, self.state, spec_edit=lambda spec: resources(spec).pop("requests"))).exit_code)   # also fine unfilled
        for label, edit in {"request below the limit": lambda spec: resources(spec)["requests"].update(memory="1Gi"),
                            "request above the limit": lambda spec: resources(spec)["requests"].update(memory="3Gi"),
                            "request for another resource": lambda spec: resources(spec)["requests"].update(**{"example.test/gpu": "1"})}.items():
            self.mutated(edit, "spec.containers[0].resources")

    def test_the_tmp_size_limit_is_compared_by_exact_quantity(self) -> None:
        self.config = check_jobs.load_config({check_jobs.CONFIG_ENV: config_json(stateMount=str(self.state), tmpSize="1.5Gi")})
        tmp = lambda spec: spec["volumes"][1]["emptyDir"]   # noqa: E731
        for good in ("1536Mi", "1.5Gi", "1610612736", "1572864Ki", "1610612736e0"):
            self.assertEqual(0, self.run_job("cat hello.txt", FakeCluster(self, self.state, spec_edit=lambda spec, good=good: tmp(spec).update(sizeLimit=good))).exit_code, good)
        for bad in ("1537Mi", "2Gi", "1.5G", "0", "junk", None):
            self.mutated(lambda spec, bad=bad: tmp(spec).update(sizeLimit=bad), "spec" if bad in ("junk", None) else "spec.volumes")
        self.mutated(lambda spec: tmp(spec).pop("sizeLimit"), "spec.volumes")
        self.mutated(lambda spec: tmp(spec).update(medium=""), "spec.volumes")

    def test_quantities_are_reduced_to_exact_numbers(self) -> None:
        same = (("1.5Gi", "1536Mi"), ("1e3", "1k"), ("1000m", "1"), ("0.5", "500m"), ("1E", "1e18"), ("1Ei", str(2 ** 60)), ("100u", "0.1m"), (".5", "500m"), ("5.", "5"), ("0", "0m"),
                ("1e-3", "1m"), (2, "2000m"), (1.5, "1500m"), ("12E6", "12M"), ("1Pi", "1024Ti"))
        for left, right in same:
            self.assertEqual(check_jobs._canonical_quantity(left), check_jobs._canonical_quantity(right), (left, right))   # noqa: SLF001
        for left, right in (("1Gi", "1G"), ("1k", "1Ki"), ("1m", "1"), ("1e3", "1e4")):
            self.assertNotEqual(check_jobs._canonical_quantity(left), check_jobs._canonical_quantity(right), (left, right))   # noqa: SLF001

    def test_pod_labels_must_be_the_built_ones_plus_only_the_job_controllers(self) -> None:
        def run(edit):
            return self.run_with(meta_edit=lambda meta: edit(meta["labels"]) if edit else None)
        self.assertEqual(0, run(None).exit_code)
        refused = {
            "metadata.labels.team": lambda labels: labels.update(team="elsewhere"),
            "metadata.labels.app.kubernetes.io/component": lambda labels: labels.update({"app.kubernetes.io/component": "other"}),
            "metadata.labels.app.kubernetes.io/name": lambda labels: labels.pop("app.kubernetes.io/name"),
            "metadata.labels.job-name": lambda labels: labels.update({"job-name": "another-job"}),
            "metadata.labels.batch.kubernetes.io/job-name": lambda labels: labels.update({"batch.kubernetes.io/job-name": "another-job"}),
            "metadata.labels.controller-uid": lambda labels: labels.update({"controller-uid": "uid-2"}),
            "metadata.labels.batch.kubernetes.io/controller-uid": lambda labels: labels.update({"batch.kubernetes.io/controller-uid": "uid-2"}),
            "metadata.labels.pod-template-hash": lambda labels: labels.update({"pod-template-hash": "abc"}),
        }
        for field, edit in refused.items():
            with self.assertRaises(CheckJobError, msg=field) as caught:
                run(edit)
            self.assertIn(f"`{field}`", str(caught.exception), field)
            self.assertIn("An admission webhook or policy mutated the check pod", str(caught.exception), field)
        with self.assertRaises(CheckJobError):
            self.run_with(meta_edit=lambda meta: meta.pop("labels"))
        with self.assertRaises(CheckJobError):
            self.run_with(meta_edit=lambda meta: meta.update(labels="x"))
        # without a known Job uid the controller-uid labels cannot be checked, so they are refused rather than trusted
        with self.assertRaises(CheckJobError):
            check_jobs._require_pod_metadata({"metadata": {"labels": {**check_jobs.job_labels(self.config), "controller-uid": "u"}}}, check_jobs.job_labels(self.config), "j", None)   # noqa: SLF001

    def test_pod_annotations_are_refused_unless_named_on_the_allowlist(self) -> None:
        self.assertEqual(0, self.run_with(meta_edit=lambda meta: meta.update(annotations={})).exit_code)
        for bad_annotations in ({"sidecar.example.test/inject": "true"}, {"a": "b", "c": "d"}, "x", ["x"]):
            with self.assertRaises(CheckJobError, msg=str(bad_annotations)) as caught:
                self.run_with(meta_edit=lambda meta, value=bad_annotations: meta.update(annotations=value))
            self.assertIn("`metadata.annotations`", str(caught.exception))
            self.assertNotIn("sidecar.example.test", str(caught.exception))
        with patch.object(check_jobs, "_POD_ANNOTATION_ALLOWLIST", frozenset({"known.example.test/note"})):
            self.assertEqual(0, self.run_with(meta_edit=lambda meta: meta.update(annotations={"known.example.test/note": "1"})).exit_code)
            with self.assertRaises(CheckJobError):
                self.run_with(meta_edit=lambda meta: meta.update(annotations={"known.example.test/note": "1", "other": "2"}))

    def test_a_pod_returned_by_a_real_cluster_dry_run_is_accepted(self) -> None:
        """Server-side dry-run output (kind v1.37, `kubectl create --dry-run=server`) of the pod the controller builds, with a limits-only
        resources block and a 1.5Gi tmp: the API server wrote 1536Mi, copied the limits into the requests and added the defaults named in the tables."""
        folder = SOURCE / "tests" / "fixtures" / "kube_check_pod_dry_run"
        pod, job = json.loads((folder / "pod-dryrun.json").read_text()), json.loads((folder / "job-dryrun.json").read_text())
        config = JobFallbackConfig(image=IMAGE.replace("a1b2c3d4" * 8, HEX), pull_policy="IfNotPresent", claim="state-rel-forgecommand-0", state_mount="/state", instance="rel",
                                   name="forgecommand-check", selector_labels={"app.kubernetes.io/name": "forgecommand", "app.kubernetes.io/instance": "rel"},
                                   resources={"limits": {"cpu": "2", "memory": "2Gi"}}, max_seconds=900, tmp_size="1.5Gi", pull_secrets=())
        built = check_jobs.build_job(config, "fc-check-dryrun0001", "cat hello.txt", "d" * 64, 60)
        self.assertEqual("1536Mi", pod["spec"]["volumes"][1]["emptyDir"]["sizeLimit"])
        self.assertEqual({"cpu": "2", "memory": "2Gi"}, pod["spec"]["containers"][0]["resources"]["requests"])
        check_jobs._require_built_spec(pod, built["spec"]["template"]["spec"])   # noqa: SLF001
        template = job["spec"]["template"]["metadata"]
        pod["metadata"]["labels"] = template["labels"]   # the Job controller copies the template labels, which carry its own four
        check_jobs._require_pod_metadata(pod, built["spec"]["template"]["metadata"]["labels"], "fc-check-dryrun0001", job["metadata"]["uid"])   # noqa: SLF001
        self.assertNotIn("annotations", pod["metadata"])


class SnapshotTests(Fixture):
    def test_snapshot_copies_files_without_git_metadata_and_never_follows_symlinks(self) -> None:
        (self.worktree / "run.sh").write_text("echo hi\n")
        os.chmod(self.worktree / "run.sh", 0o755)
        (self.worktree / "sub").mkdir()
        (self.worktree / "sub" / "x.txt").write_text("x")
        (self.worktree / "link").symlink_to("/etc/passwd")
        target = self.base / "snap"
        digest = check_jobs.stage_snapshot(self.worktree, target)
        self.assertFalse((target / ".git").exists())
        self.assertEqual("hello\n", (target / "hello.txt").read_text())
        self.assertTrue(os.access(target / "run.sh", os.X_OK))
        self.assertTrue((target / "link").is_symlink())
        self.assertEqual("/etc/passwd", os.readlink(target / "link"))
        self.assertEqual(digest, check_jobs.tree_digest(target))

    def test_digest_changes_with_content_names_modes_and_links(self) -> None:
        first = check_jobs.stage_snapshot(self.worktree, self.base / "a")
        (self.worktree / "hello.txt").write_text("hello!\n")
        self.assertNotEqual(first, check_jobs.stage_snapshot(self.worktree, self.base / "b"))
        (self.worktree / "hello.txt").write_text("hello\n")
        self.assertEqual(first, check_jobs.stage_snapshot(self.worktree, self.base / "c"))
        os.chmod(self.worktree / "hello.txt", 0o755)
        self.assertNotEqual(first, check_jobs.stage_snapshot(self.worktree, self.base / "d"))
        os.chmod(self.worktree / "hello.txt", 0o644)
        (self.worktree / "empty").mkdir()
        self.assertNotEqual(first, check_jobs.stage_snapshot(self.worktree, self.base / "e"))

    def test_special_files_and_oversized_trees_are_refused(self) -> None:
        os.mkfifo(self.worktree / "pipe")
        with self.assertRaises(CheckJobError) as caught:
            check_jobs.stage_snapshot(self.worktree, self.base / "fifo")
        self.assertIn("special file", str(caught.exception))
        os.unlink(self.worktree / "pipe")
        with patch.object(check_jobs, "SNAPSHOT_MAX_BYTES", 3), self.assertRaises(CheckJobError) as caught:
            check_jobs.stage_snapshot(self.worktree, self.base / "big")
        self.assertIn("larger than", str(caught.exception))
        with self.assertRaises(CheckJobError):
            check_jobs.stage_snapshot(self.base / "missing", self.base / "none")

    def test_stale_snapshots_are_purged_and_fresh_or_unrelated_ones_are_not(self) -> None:
        root = self.base / "inputs"
        root.mkdir()
        for name in ("fc-check-aaaaaaaaaaaa", "fc-check-bbbbbbbbbbbb", "keep-me"):
            (root / name).mkdir()
            (root / name / "f").write_text("x")
        old = 1_000_000.0
        os.utime(root / "fc-check-aaaaaaaaaaaa", (old, old))
        os.utime(root / "keep-me", (old, old))
        self.assertEqual(1, check_jobs.purge_stale_snapshots(root))
        self.assertEqual(["fc-check-bbbbbbbbbbbb", "keep-me"], sorted(p.name for p in root.iterdir()))


class JobManifestTests(Fixture):
    def test_the_job_is_isolated_bounded_and_carries_no_credentials(self) -> None:
        job = check_jobs.build_job(self.config, "fc-check-0123456789ab", "make test", "d" * 64, 120)
        self.assertEqual(("batch/v1", "Job"), (job["apiVersion"], job["kind"]))
        spec = job["spec"]
        self.assertEqual(0, spec["backoffLimit"])
        self.assertEqual(240, spec["activeDeadlineSeconds"])
        self.assertEqual(600, spec["ttlSecondsAfterFinished"])
        pod = spec["template"]["spec"]
        self.assertIs(False, pod["automountServiceAccountToken"])
        for flag in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace", "enableServiceLinks"):
            self.assertIs(False, pod[flag], flag)
        self.assertNotIn("serviceAccountName", pod)  # the namespace default account, with no token mounted
        self.assertEqual("Never", pod["restartPolicy"])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual("RuntimeDefault", pod["securityContext"]["seccompProfile"]["type"])
        (container,) = pod["containers"]
        context = container["securityContext"]
        self.assertIs(False, context["allowPrivilegeEscalation"])
        self.assertIs(False, context["privileged"])
        self.assertIs(True, context["readOnlyRootFilesystem"])
        self.assertEqual(["ALL"], context["capabilities"]["drop"])
        self.assertEqual(10001, context["runAsUser"])
        self.assertIn("limits", container["resources"])
        self.assertEqual("/workspace", container["workingDir"])
        mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
        self.assertIs(True, mounts["workspace"]["readOnly"])
        self.assertEqual(".runtime/check-inputs/fc-check-0123456789ab", mounts["workspace"]["subPath"])
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual({"claimName": "state-rel-forgecommand-0", "readOnly": True}, volumes["workspace"]["persistentVolumeClaim"])
        self.assertEqual("Memory", volumes["tmp"]["emptyDir"]["medium"])
        affinity = pod["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]
        self.assertEqual(CONFIG["selectorLabels"], affinity["labelSelector"]["matchLabels"])
        self.assertEqual("forgecommand-check", job["metadata"]["labels"]["app.kubernetes.io/name"])
        self.assertEqual(["/opt/forgecommand/bin/python", "-I", "-m", "forgecommand.check_job_runner"], container["command"])
        serialized = json.dumps(job)
        for forbidden in ("hostPath", "secret", "token", "privileged\": true"):
            self.assertNotIn(forbidden, serialized.replace('"privileged": false', ""), forbidden)


class RunCheckJobTests(Fixture):
    def test_a_passing_check_returns_its_verified_output_and_cleans_up(self) -> None:
        cluster = FakeCluster(self, self.state)
        outcome = self.run_job("test -f hello.txt && echo found", cluster)
        self.assertEqual((0, "found\n", False), (outcome.exit_code, outcome.output, outcome.timed_out))
        self.assertIn(("DELETE", f"/apis/batch/v1/namespaces/ns-test/jobs/{cluster.job['metadata']['name']}"), cluster.requests)
        self.assertFalse(cluster.snapshot_seen.exists(), "the staged copy is removed")
        self.assertEqual([], list((self.state / check_jobs.STAGING_SUBPATH).iterdir()))
        self.assertEqual("test -f hello.txt && echo found", cluster.job["spec"]["template"]["spec"]["containers"][0]["env"][0]["value"])

    def test_a_failing_check_returns_its_exit_code(self) -> None:
        outcome = self.run_job("echo broken; exit 3", FakeCluster(self, self.state))
        self.assertEqual((3, "broken\n"), (outcome.exit_code, outcome.output))

    def test_the_check_sees_the_candidate_but_none_of_the_controllers_environment(self) -> None:
        with patch.dict(os.environ, {"FORGECOMMAND_SECRET_FOR_TEST": "leak", "AWS_ACCESS_KEY_ID": "leak"}):
            outcome = self.run_job("env | sort; cat hello.txt", FakeCluster(self, self.state))
            listing = self.run_job("ls -a", FakeCluster(self, self.state))
        self.assertEqual(0, outcome.exit_code)
        self.assertEqual({".", "..", "hello.txt"}, set(listing.output.split()))
        self.assertNotIn("leak", outcome.output)
        self.assertNotIn("FORGECOMMAND_", outcome.output)
        self.assertIn("hello", outcome.output)
        self.assertIn("PATH=/usr/bin:/bin", outcome.output)

    def test_a_check_that_runs_too_long_is_stopped_and_reported_as_a_timeout(self) -> None:
        outcome = self.run_job("sleep 30", FakeCluster(self, self.state), timeout=1)
        self.assertEqual((124, True), (outcome.exit_code, outcome.timed_out))
        self.assertIn("1 second limit", outcome.output)

    def test_output_is_bounded(self) -> None:
        outcome = self.run_job("head -c 300000 /dev/zero | tr '\\0' 'x'; echo END", FakeCluster(self, self.state))
        self.assertEqual(0, outcome.exit_code)
        self.assertLessEqual(len(outcome.output), check_jobs.OUTPUT_LIMIT)
        self.assertTrue(outcome.output.endswith("END\n"))

    def test_a_pass_cannot_be_forged_by_the_log_alone(self) -> None:
        def forged(environment, **overrides):
            output = "ok\n"
            record = {
                "schema": 2, "input_digest": environment[check_jobs.DIGEST_ENV], "observed_digest": environment[check_jobs.DIGEST_ENV],
                "command_sha256": hashlib.sha256(environment[check_jobs.SOURCE_ENV].encode()).hexdigest(), "exit_code": 0, "timed_out": False,
                "output": output, "output_sha256": hashlib.sha256(output.encode()).hexdigest(), "network_isolated": True, "program": None,
            }
            record.update(overrides)
            return check_jobs.RESULT_MARKER + json.dumps(record) + "\n"

        # Sanity: an honest hand-made record is accepted.
        outcome = self.run_job("true", FakeCluster(self, self.state, log=lambda env: forged(env)))
        self.assertEqual(0, outcome.exit_code)
        cases = {
            "wrong input digest": lambda env: forged(env, input_digest="0" * 64),
            "wrong observed digest": lambda env: forged(env, observed_digest="0" * 64),
            "wrong command": lambda env: forged(env, command_sha256="0" * 64),
            "wrong output digest": lambda env: forged(env, output_sha256="0" * 64),
            "exit code differs from Kubernetes": lambda env: forged(env, exit_code=1),
            "unknown field": lambda env: forged(env, extra=1),
            "network not isolated": lambda env: forged(env, network_isolated=False),
            "isolation not boolean": lambda env: forged(env, network_isolated="yes"),
            "bad schema": lambda env: forged(env, schema=3),
            "schema true": lambda env: forged(env, schema=True),
            "program missing": lambda env: _without_program(forged, env),
            "program set for a task string": lambda env: forged(env, program={"path": "true", "real": "/usr/bin/true", "interpreter": None, "inspection": "passed"}),
            "timed_out not boolean": lambda env: forged(env, timed_out="no"),
            "exit 0 with timed_out true": lambda env: forged(env, timed_out=True),
            "exit code 0.0": lambda env: forged(env, exit_code=0.0),
            "exit code -0.0": lambda env: forged(env, exit_code=-0.0),
            "exit code false": lambda env: forged(env, exit_code=False),
            "timed out with exit code 124.0": lambda env: forged(env, exit_code=124.0, timed_out=True),
            "no record": lambda env: "nothing useful\n",
            "two records": lambda env: forged(env) + forged(env),
            "not json": lambda env: check_jobs.RESULT_MARKER + "{broken\n",
        }
        for label, log in cases.items():
            with self.assertRaises(CheckJobError, msg=label):
                self.run_job("true", FakeCluster(self, self.state, log=log))

    def test_a_non_zero_exit_without_a_record_still_fails_without_claiming_unavailable(self) -> None:
        outcome = self.run_job("true", FakeCluster(self, self.state, log=lambda env: "killed\n", exit_code=137))
        self.assertEqual(137, outcome.exit_code)
        self.assertIn("without a result record", outcome.output)

    def test_a_mismatched_staged_candidate_is_reported_by_the_pod_and_refused(self) -> None:
        cluster = FakeCluster(self, self.state)
        original = cluster.run_pod

        def tamper() -> None:
            (cluster.snapshot_seen / "hello.txt").write_text("tampered\n")
            original()

        cluster.run_pod = tamper
        marker = self.worktree / "should-not-exist"
        with self.assertRaises(CheckJobError) as caught:
            self.run_job(f"touch {marker}", cluster)
        self.assertIn("digest mismatch", str(caught.exception))
        self.assertFalse(marker.exists())

    def test_unknown_states_and_missing_permissions_fail_closed(self) -> None:
        clock = iter(range(0, 10_000, 40))
        with self.assertRaises(CheckJobError) as caught:
            check_jobs.run_check_job(self.config, FakeCluster(self, self.state, never_finishes=True).api(), "true", self.worktree, 5,
                                     sleep=lambda _s: None, clock=lambda: float(next(clock)))
        self.assertIn("state is unknown", str(caught.exception))
        self.assertEqual([], list((self.state / check_jobs.STAGING_SUBPATH).iterdir()), "the staged copy is removed on every error")
        for options, text in (
            ({"pods": []}, "exactly one pod"),
            ({"pods": [{}, {}]}, "exactly one pod"),
            ({"waiting": True}, "ImagePullBackOff"),
            ({"owner_uid": "someone-else"}, "not owned"),
        ):
            with self.assertRaises(CheckJobError, msg=str(options)) as caught:
                self.run_job("true", FakeCluster(self, self.state, **options))
            self.assertIn(text, str(caught.exception))
        for status, text in ((403, "lacks the namespace-scoped Role"), (403, "forgecommand setup kubernetes"), (401, "service-account token"), (500, "unexpected status 500"), (409, "unexpected status 409")):
            with self.assertRaises(CheckJobError, msg=str(status)) as caught:
                self.run_job("true", FakeCluster(self, self.state, status_for={("POST", "jobs"): status}))
            self.assertIn(text, str(caught.exception))

    def test_status_messages_and_hostile_reasons_are_never_repeated(self) -> None:
        for label, options, absent in (
            ("waiting message", {"waiting": True, "waiting_message": "pull failed: password=hunter2 Bearer abc.def.ghi"}, ("hunter2", "abc.def.ghi")),
            ("hostile waiting reason", {"waiting": True, "waiting_reason": "Bad reason: token=x"}, ("token=x", "Bad reason")),
            ("job condition", {"waiting": True, "failed": True, "condition_extra": {"reason": "BackoffLimitExceeded", "message": "password=hunter2 Bearer zzz"}}, ("hunter2", "zzz")),
            ("hostile job reason", {"waiting": True, "failed": True, "condition_extra": {"reason": "oops token=y", "message": "m"}}, ("token=y", "oops")),
        ):
            with self.assertRaises(CheckJobError, msg=label) as caught:
                self.run_job("true", FakeCluster(self, self.state, **options))
            text = str(caught.exception)
            self.assertIn("the check pod never ran to completion", text, label)
            self.assertIn("kubectl describe pod", text, label)
            for secret in absent:
                self.assertNotIn(secret, text, label)
        with self.assertRaises(CheckJobError) as caught:
            self.run_job("true", FakeCluster(self, self.state, waiting=True, waiting_reason="Bad reason: token=x"))
        self.assertIn("an unrecognized reason", str(caught.exception))
        with self.assertRaises(CheckJobError) as caught:
            self.run_job("true", FakeCluster(self, self.state, waiting=True, failed=True, condition_extra={"reason": "BackoffLimitExceeded"}))
        self.assertIn("BackoffLimitExceeded", str(caught.exception))

    def test_a_single_word_secret_is_not_repeated_as_a_reason(self) -> None:
        """ECO-D-092: a CamelCase-shaped single word passes any shape test, so only an allowlist of known reasons is shown."""
        for word in ("BearerAbcDef", "TokenSecretValue", "Password"):
            self.assertEqual("an unrecognized reason", check_jobs._safe_reason(word))
            self.assertEqual("ImagePullBackOff", check_jobs._safe_reason("ImagePullBackOff"))
            with self.assertRaises(CheckJobError, msg=word) as caught:
                self.run_job("true", FakeCluster(self, self.state, waiting=True, waiting_reason=word))
            self.assertNotIn(word, str(caught.exception))
            self.assertIn("an unrecognized reason", str(caught.exception))
            self.assertIn("kubectl describe pod", str(caught.exception))
            with self.assertRaises(CheckJobError, msg=word) as caught:
                self.run_job("true", FakeCluster(self, self.state, waiting=True, failed=True, condition_extra={"reason": word}))
            self.assertNotIn(word, str(caught.exception))
        self.assertEqual("an unrecognized reason", check_jobs._safe_reason(None))
        self.assertEqual("an unrecognized reason", check_jobs._safe_reason(["OOMKilled"]))

    def test_a_terminated_reason_is_allowlisted_too(self) -> None:
        for word, shown in (("BearerAbcDef", False), ("OOMKilled", True)):
            outcome = self.run_job("true", FakeCluster(self, self.state, log=lambda env: "killed\n", exit_code=137, terminated_reason=word))
            self.assertIn("without a result record", outcome.output)
            self.assertEqual(shown, word in outcome.output, word)
            self.assertIn(word if shown else "an unrecognized reason", outcome.output)

    def test_the_log_is_bound_to_the_verified_pod_by_uid(self) -> None:
        self.assertEqual(0, self.run_job("true", FakeCluster(self, self.state)).exit_code)   # unchanged uid is accepted
        def swapped():
            return 200, json.dumps({"metadata": {"name": "x", "uid": "another-uid"}}).encode()
        refusals = (
            ("swapped pod", {"pod_after": swapped}),
            ("deleted pod", {"pod_after": lambda: (404, b"{}")}),
            ("non-JSON object", {"pod_after": lambda: (200, b"[]")}),
            ("missing uid", {"pod_uid": None}),
            ("empty uid", {"pod_uid": ""}),
            ("numeric uid", {"pod_uid": 7}),
        )
        for label, options in refusals:
            cluster = FakeCluster(self, self.state, **options)
            with self.assertRaises(CheckJobError, msg=label) as caught:
                self.run_job("true", cluster)
            text = str(caught.exception)
            self.assertIn("result was refused", text, label)
            self.assertNotIn("another-uid", text, label)
            if "uid" in label:
                self.assertFalse(cluster.log_read, "no log is read for a pod without a usable uid")

    def test_a_missing_service_account_token_is_a_plain_error(self) -> None:
        cluster = FakeCluster(self, self.state)
        (cluster.service_account / "token").unlink()
        with self.assertRaises(CheckJobError) as caught:
            self.run_job("true", cluster)
        self.assertIn("verification.jobFallback.enabled=true", str(caught.exception))
        # FC-41.4-DR2: the guided path comes first; the by-hand --set is only for a release the setup did not make
        text = str(caught.exception)
        self.assertIn("forgecommand setup kubernetes", text)
        self.assertLess(text.index("forgecommand setup wizard"), text.index("--reuse-values"))
        self.assertNotIn("install the chart with", text)

    def test_a_bad_command_is_refused_before_anything_is_created(self) -> None:
        cluster = FakeCluster(self, self.state)
        for command in ("", "   ", "a\x00b"):
            with self.assertRaises(CheckJobError):
                self.run_job(command, cluster)
        self.assertEqual([], cluster.requests)


class RunnerTests(Fixture):
    def test_the_runner_refuses_to_run_anything_when_the_input_digest_differs(self) -> None:
        marker = self.base / "ran"
        workspace = self.base / "ws"
        digest = check_jobs.stage_snapshot(self.worktree, workspace)
        (workspace / "hello.txt").write_text("changed")
        output = io.StringIO()
        with patch.object(check_job_runner, "WORKSPACE", str(workspace)), contextlib.redirect_stdout(output):
            code = check_job_runner.run(f"touch {marker}", digest, 10)
        self.assertEqual(125, code)
        self.assertFalse(marker.exists())
        record = json.loads(output.getvalue().split(check_jobs.RESULT_MARKER, 1)[1])
        self.assertEqual(125, record["exit_code"])
        self.assertNotEqual(record["input_digest"], record["observed_digest"])

    def test_a_signal_death_maps_to_the_shell_convention_and_stragglers_are_killed(self) -> None:
        cluster = FakeCluster(self, self.state)
        outcome = self.run_job("sleep 100 & kill -9 $$", cluster)
        self.assertEqual(137, outcome.exit_code)

    def test_a_pod_that_can_still_reach_the_network_runs_nothing_and_the_controller_says_why(self) -> None:
        marker = self.base / "ran"
        cluster = FakeCluster(self, self.state, isolation=lambda: (False, "the pod can still reach 10.96.0.1:443"))
        with self.assertRaises(CheckJobError) as caught:
            self.run_job(f"touch {marker}", cluster)
        self.assertFalse(marker.exists())
        self.assertIn("network plugin must enforce NetworkPolicy", str(caught.exception))
        self.assertIn("10.96.0.1:443", str(caught.exception))

    def test_isolation_probe_waits_for_a_late_policy_and_fails_closed_otherwise(self) -> None:
        calls: list[tuple[str, int]] = []
        answers = iter([True, True, False, False])  # first round both open, second round both closed

        def reachable(host, port, timeout):
            calls.append((host, port))
            return next(answers)

        with patch.object(check_job_runner.time, "sleep", lambda _s: None):
            self.assertEqual((True, ""), check_job_runner.network_isolation([("10.0.0.1", 443), ("10.0.0.2", 53)], reachable=reachable, wait=30))
        self.assertEqual(4, len(calls))
        ok, why = check_job_runner.network_isolation([("10.0.0.1", 443)], reachable=lambda *_a: True, wait=0)
        self.assertFalse(ok)
        self.assertIn("10.0.0.1:443", why)
        ok, why = check_job_runner.network_isolation([], reachable=lambda *_a: False, wait=0)
        self.assertFalse(ok)
        self.assertIn("cannot be confirmed", why)

    def test_probe_targets_come_from_the_controller_and_the_resolver(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            resolv = Path(temp) / "resolv.conf"
            resolv.write_text("search ns.svc.cluster.local\nnameserver 10.96.0.10\nnameserver 10.96.0.10\n")
            real_path = check_job_runner.Path
            with patch.dict(os.environ, {check_jobs.PROBE_ENV: json.dumps([["10.96.0.1", 443]])}), \
                    patch.object(check_job_runner, "Path", lambda value: resolv if value == "/etc/resolv.conf" else real_path(value)):
                self.assertEqual([("10.96.0.1", 443), ("10.96.0.10", 53)], check_job_runner._probe_targets())
        with patch.dict(os.environ, {check_jobs.PROBE_ENV: "not json"}):
            self.assertIsInstance(check_job_runner._probe_targets(), list)

    def test_the_job_carries_the_probe_targets(self) -> None:
        job = check_jobs.build_job(self.config, "fc-check-0123456789ab", "true", "d" * 64, 60, [("10.96.0.1", 443)])
        env = {item["name"]: item["value"] for item in job["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual([["10.96.0.1", 443]], json.loads(env[check_jobs.PROBE_ENV]))

    def test_main_requires_its_inputs(self) -> None:
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(125, check_job_runner.main())


class PermissionTests(Fixture):
    def test_missing_permissions_are_named(self) -> None:
        cluster = FakeCluster(self, self.state)
        allowed = {("batch", "jobs", "create"), ("batch", "jobs", "get")}

        def handle(method, path, headers, body):
            spec = json.loads(body)["spec"]["resourceAttributes"]
            key = (spec["group"], spec["resource"] + ("/" + spec["subresource"] if "subresource" in spec else ""), spec["verb"])
            return 201, json.dumps({"status": {"allowed": key in allowed}}).encode()

        api = check_jobs.KubernetesApi(service_account_dir=cluster.service_account, transport=handle)
        missing = check_jobs.permission_gaps(api)
        self.assertIn("delete jobs", missing)
        self.assertIn("get pods/log", missing)
        self.assertNotIn("create jobs", missing)
        self.assertEqual(len(check_jobs.REQUIRED_PERMISSIONS) - 2, len(missing))

    def test_an_unusable_certificate_authority_file_is_a_plain_error_and_nothing_is_sent(self) -> None:
        cluster = FakeCluster(self, self.state)
        api = check_jobs.KubernetesApi(service_account_dir=cluster.service_account)  # the real HTTPS transport
        with self.assertRaises(CheckJobError) as caught:
            api.request("GET", "/version")
        self.assertIn("certificate authority file is missing", str(caught.exception))
        (cluster.service_account / "ca.crt").write_text("not a certificate")
        with self.assertRaises(CheckJobError) as caught:
            api.request("GET", "/version")
        self.assertIn("cannot be read as certificates", str(caught.exception))

    def test_required_permissions_are_namespace_scoped_job_rights_only(self) -> None:
        self.assertEqual(
            {("batch", "jobs", verb) for verb in ("create", "get", "list", "watch", "delete")} | {("", "pods", "get"), ("", "pods", "list"), ("", "pods/log", "get")},
            set(check_jobs.REQUIRED_PERMISSIONS))


class CheckPathTests(Fixture):
    def environment(self):
        return patch.dict(os.environ, {check_jobs.CONFIG_ENV: config_json(stateMount=str(self.state))})

    def test_without_configuration_the_path_is_the_in_process_sandbox_or_unavailable(self) -> None:
        with patch.object(verification, "probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")):
            state = verification.describe_check_path()
        self.assertEqual((verification.PATH_IN_PROCESS, True, False), (state["path"], state["available"], state["job_fallback"]["configured"]))
        with patch.object(verification, "probe_check_sandbox", return_value=(False, "bubblewrap cannot create its sandbox here")):
            state = verification.describe_check_path()
        self.assertEqual((verification.PATH_UNAVAILABLE, False), (state["path"], state["available"]))

    def test_the_in_process_sandbox_is_preferred_when_it_works(self) -> None:
        with self.environment(), patch.object(verification, "probe_check_sandbox", return_value=(True, "ok")):
            self.assertEqual(verification.PATH_IN_PROCESS, verification.describe_check_path()["path"])
            self.assertIsNone(verification._job_backend())

    def test_the_job_fallback_is_used_only_when_configured_and_permitted(self) -> None:
        cluster = FakeCluster(self, self.state)
        with self.environment(), patch.object(verification, "probe_check_sandbox", return_value=(False, "no user namespaces")), \
                patch.object(check_jobs, "new_api", return_value=cluster.api()), patch.object(check_jobs, "permission_gaps", return_value=[]):
            state = verification.describe_check_path()
            self.assertEqual((verification.PATH_JOB, True, True), (state["path"], state["available"], state["job_fallback"]["ready"]))
            self.assertIsNotNone(verification._job_backend())
        with self.environment(), patch.object(verification, "probe_check_sandbox", return_value=(False, "no user namespaces")), \
                patch.object(check_jobs, "new_api", return_value=cluster.api()), patch.object(check_jobs, "permission_gaps", return_value=["create jobs"]):
            state = verification.describe_check_path()
            self.assertEqual((verification.PATH_UNAVAILABLE, False, False), (state["path"], state["available"], state["job_fallback"]["ready"]))
            self.assertIn("create jobs", state["job_fallback"]["detail"])

    def test_a_malformed_configuration_makes_checks_unavailable_not_unsandboxed(self) -> None:
        with patch.dict(os.environ, {check_jobs.CONFIG_ENV: "{broken"}), patch.object(verification, "probe_check_sandbox", return_value=(False, "no")):
            state = verification.describe_check_path()
            self.assertEqual(verification.PATH_UNAVAILABLE, state["path"])
            results = verification.run_checks(self.worktree, ["true"])
        self.assertEqual((False, 126), (results[0].passed, results[0].returncode))
        self.assertIn("not valid JSON", results[0].output)

    def test_run_checks_runs_each_check_as_a_job_when_the_sandbox_cannot_start(self) -> None:
        cluster = FakeCluster(self, self.state)
        with self.environment(), patch.object(verification, "probe_check_sandbox", return_value=(False, "no")), patch.object(check_jobs, "new_api", return_value=cluster.api()):
            results = verification.run_checks(self.worktree, ["cat hello.txt", "echo second"])
        self.assertEqual([(True, 0, "hello\n"), (True, 0, "second\n")], [(r.passed, r.returncode, r.output) for r in results])

    def test_a_failing_job_check_stops_the_list_and_an_unavailable_one_is_not_a_pass(self) -> None:
        cluster = FakeCluster(self, self.state)
        with self.environment(), patch.object(verification, "probe_check_sandbox", return_value=(False, "no")), patch.object(check_jobs, "new_api", return_value=cluster.api()):
            results = verification.run_checks(self.worktree, ["exit 2", "echo never"])
        self.assertEqual([(False, 2)], [(r.passed, r.returncode) for r in results])
        broken = FakeCluster(self, self.state, status_for={("POST", "jobs"): 403})
        with self.environment(), patch.object(verification, "probe_check_sandbox", return_value=(False, "no")), patch.object(check_jobs, "new_api", return_value=broken.api()):
            results = verification.run_checks(self.worktree, ["true", "echo never"])
        self.assertEqual([(False, 126)], [(r.passed, r.returncode) for r in results])
        self.assertIn("Kubernetes Job fallback could not run the check", results[0].output)

    def test_an_injected_argv_factory_keeps_the_old_behaviour_and_never_selects_jobs(self) -> None:
        with self.environment(), patch.object(verification, "probe_check_sandbox", side_effect=AssertionError("must not probe")):
            results = verification.run_checks(self.worktree, ["true"], argv_factory=lambda command, worktree: ["/usr/bin/true"])
        self.assertTrue(results[0].passed)


class DoctorPathTests(unittest.TestCase):
    def report(self, state: dict) -> dict:
        from forgecommand import doctor
        from tests.test_controller_lock_health import make_root

        with tempfile.TemporaryDirectory() as temp:
            root = make_root(Path(temp))
            with patch.object(verification, "describe_check_path", return_value=state):
                report = doctor.run_doctor_read_only(root)
        return next(check for check in report["checks"] if check["check_id"] == "sandbox.controller_checks")

    def test_doctor_names_the_path_in_use_and_what_to_do(self) -> None:
        fallback_off = {"configured": False, "ready": None, "detail": "not configured"}
        item = self.report({"path": verification.PATH_IN_PROCESS, "available": True, "sandbox": "bubblewrap sandbox starts", "job_fallback": fallback_off})
        self.assertEqual("HEALTHY", item["status"])
        self.assertIn("in-process sandbox", item["reason"])
        self.assertEqual(verification.PATH_IN_PROCESS, item["evidence"]["path"])
        item = self.report({"path": verification.PATH_JOB, "available": True, "sandbox": "bubblewrap cannot create its sandbox here",
                            "job_fallback": {"configured": True, "ready": True, "detail": "ok"}})
        self.assertEqual("HEALTHY", item["status"])
        self.assertIn("Job fallback", item["reason"])
        self.assertTrue(item["evidence"]["available"])
        unavailable = {"path": verification.PATH_UNAVAILABLE, "available": False, "sandbox": "bubblewrap is not installed", "job_fallback": fallback_off}
        # Each install type is told only its own fix (the install type is the same explicit signal the setup commands use).
        with patch.dict(os.environ, {"FORGECOMMAND_KUBERNETES": "1", "FORGECOMMAND_CONTAINER": "1"}):
            item = self.report(unavailable)
        self.assertEqual("DEGRADED", item["status"])
        self.assertIn("fail closed", item["reason"])
        self.assertIn("path: unavailable", item["reason"])
        self.assertIn("verification.jobFallback.enabled=true", item["remediation"])
        # FC-41.4-DR1: the guided path comes first; the by-hand --set is only for a release the setup did not make, and no file is edited
        self.assertIn("forgecommand setup kubernetes", item["remediation"])
        self.assertIn("check-isolation", item["remediation"])
        self.assertIn("--reuse-values", item["remediation"])
        self.assertNotIn("Helm values", item["remediation"])
        self.assertNotIn("settings.sh", item["remediation"])
        self.assertIn("choose Retry", item["remediation"])
        with patch.dict(os.environ, {"FORGECOMMAND_KUBERNETES": "", "FORGECOMMAND_CONTAINER": "1"}):
            item = self.report(unavailable)
        self.assertIn("settings.sh plan --overlay check-sandbox", item["remediation"])
        self.assertIn("settings.sh apply --confirm", item["remediation"])
        self.assertNotIn("helm upgrade", item["remediation"])
        with patch.dict(os.environ, {"FORGECOMMAND_KUBERNETES": "", "FORGECOMMAND_CONTAINER": ""}):
            item = self.report(unavailable)
        self.assertIn("unprivileged user namespaces", item["remediation"])
        self.assertIn("host install", item["remediation"])
        self.assertNotIn("settings.sh", item["remediation"])
        self.assertNotIn("helm upgrade", item["remediation"])
        self.assertIn("choose Retry", item["remediation"])
        item = self.report({"path": verification.PATH_UNAVAILABLE, "available": False, "sandbox": "no userns",
                            "job_fallback": {"configured": True, "ready": False, "detail": "the service account is not allowed to: create jobs"}})
        self.assertEqual("DEGRADED", item["status"])
        self.assertIn("not allowed to: create jobs", item["reason"])
        self.assertIn("namespace-scoped Role", item["remediation"])
        self.assertIn("forgecommand setup kubernetes", item["remediation"])
        self.assertIn("--reuse-values", item["remediation"])


class RunnerGitEnvironment(unittest.TestCase):
    def test_the_checks_git_never_fetches_missing_objects_on_its_own(self) -> None:
        from forgecommand import check_job_runner
        self.assertEqual("1", check_job_runner._ENVIRONMENT["GIT_NO_LAZY_FETCH"])


class CatalogAttestationTests(Fixture):
    """P8-04 b1a-2a (contract 14.4, 15.2 rules 5-6, R7-2, R7-5): the runner inspects a catalog check's program in the pod; the controller accepts only a schema-2 record carrying that inspection."""
    ARGV = ["/usr/bin/printf", "%s|", "x"]

    @property
    def command(self) -> str:
        return shlex.join(self.ARGV)

    def attested(self, program, **overrides):
        def log(environment):
            output = "ok\n"
            record = {
                "schema": 2, "input_digest": environment[check_jobs.DIGEST_ENV], "observed_digest": environment[check_jobs.DIGEST_ENV],
                "command_sha256": hashlib.sha256(environment[check_jobs.SOURCE_ENV].encode()).hexdigest(), "exit_code": 0, "timed_out": False,
                "output": output, "output_sha256": hashlib.sha256(output.encode()).hexdigest(), "network_isolated": True, "program": program,
            }
            record.update(overrides)
            return check_jobs.RESULT_MARKER + json.dumps(record) + "\n"
        return log

    def good(self, **changes) -> dict:
        return {"path": self.ARGV[0], "real": "/usr/bin/printf", "interpreter": None, "inspection": "passed", **changes}

    def job(self, log, argv=None):
        return self.run_job(self.command, FakeCluster(self, self.state, log=log), argv=self.ARGV if argv is None else argv)

    # -- controller: what is sent
    def test_a_catalog_check_sends_its_argv_beside_the_joined_command_and_a_task_string_does_not(self) -> None:
        argv = ["/usr/bin/printf", "it's", "$(id)", "a;b", "*", "x y"]
        job = check_jobs.build_job(self.config, "fc-check-0123456789ab", shlex.join(argv), "d" * 64, 60, None, argv)
        env = {item["name"]: item["value"] for item in job["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(argv, json.loads(env[check_jobs.PROGRAM_ENV]))
        self.assertEqual(shlex.join(argv), env[check_jobs.SOURCE_ENV])
        self.assertNotIn("exec", env[check_jobs.SOURCE_ENV].split()[:1])
        plain = check_jobs.build_job(self.config, "fc-check-0123456789ab", "make test", "d" * 64, 60)
        self.assertNotIn(check_jobs.PROGRAM_ENV, {item["name"] for item in plain["spec"]["template"]["spec"]["containers"][0]["env"]})

    def test_every_job_names_its_kind(self) -> None:
        def env_of(job):
            return {item["name"]: item["value"] for item in job["spec"]["template"]["spec"]["containers"][0]["env"]}
        argv = ["/usr/bin/true", "x"]
        self.assertEqual("catalog", env_of(check_jobs.build_job(self.config, "fc-check-0123456789ab", shlex.join(argv), "d" * 64, 60, None, argv))[check_jobs.KIND_ENV])
        self.assertEqual("task", env_of(check_jobs.build_job(self.config, "fc-check-0123456789ab", "make test", "d" * 64, 60))[check_jobs.KIND_ENV])

    def test_the_controller_refuses_an_argv_that_is_not_its_command(self) -> None:
        with self.assertRaises(CheckJobError):
            self.run_job("something else", FakeCluster(self, self.state), argv=self.ARGV)
        with self.assertRaises(CheckJobError):
            self.run_job("", FakeCluster(self, self.state), argv=[""])

    def test_the_verification_path_sends_the_catalog_argv(self) -> None:
        seen: list = []

        def fake_job(config, api, command, worktree, timeout, **kw):
            seen.append((command, kw.get("argv")))
            return check_jobs.JobOutcome(0, "ok")
        with patch.object(check_jobs, "new_api", return_value=object()), patch.object(check_jobs, "run_check_job", fake_job):
            results = verification._run_checks_as_jobs(object(), Path("."), ["make test", CatalogCheck("o/r/lint", tuple(self.ARGV))], 5)  # noqa: SLF001 - drives the controller-side Job loop with a fake API
        self.assertEqual([("make test", None), (self.command, self.ARGV)], seen)
        self.assertEqual([True, True], [item.passed for item in results])

    # -- controller: what is accepted
    def test_an_unmodified_schema_1_record_is_refused_as_an_older_image(self) -> None:
        def old(environment):
            output = "ok\n"
            record = {
                "schema": 1, "input_digest": environment[check_jobs.DIGEST_ENV], "observed_digest": environment[check_jobs.DIGEST_ENV],
                "command_sha256": hashlib.sha256(environment[check_jobs.SOURCE_ENV].encode()).hexdigest(), "exit_code": 0, "timed_out": False,
                "output": output, "output_sha256": hashlib.sha256(output.encode()).hexdigest(), "network_isolated": True,
            }
            return check_jobs.RESULT_MARKER + json.dumps(record) + "\n"
        for argv in (self.ARGV, None):
            with self.assertRaises(CheckJobError) as caught:
                self.run_job(self.command, FakeCluster(self, self.state, log=old), argv=argv)
            self.assertIn("the check Job image is older than this controller (result schema 1); set `image.digest` to this release's image", str(caught.exception))

    def test_a_good_attestation_is_accepted(self) -> None:
        outcome = self.job(self.attested(self.good()))
        self.assertEqual((0, None), (outcome.exit_code, outcome.refusal))
        self.assertEqual(0, self.job(self.attested(self.good(interpreter="/usr/bin/python3.12"))).exit_code)

    def test_a_dishonest_or_malformed_attestation_is_refused(self) -> None:
        cases = {
            "program null for a catalog check": None,
            "path differs from argv[0]": self.good(path="/usr/bin/other"),
            "extra key": {**self.good(), "extra": 1},
            "missing key": {key: value for key, value in self.good().items() if key != "interpreter"},
            "not a dict": "passed",
            "unknown inspection": self.good(inspection="ok"),
            "real outside /usr": self.good(real="/opt/x/printf"),
            "real in /bin": self.good(real="/bin/printf"),
            "real not normalised": self.good(real="/usr/bin/../bin/printf"),
            "real relative": self.good(real="usr/bin/printf"),
            "real null on passed": self.good(real=None),
            "interpreter outside /usr": self.good(interpreter="/opt/python"),
            "interpreter not normalised": self.good(interpreter="/usr//bin/python3"),
            "refused with a real": self.good(inspection="refused"),
            "refused with an interpreter": self.good(inspection="refused", real=None, interpreter="/usr/bin/x"),
        }
        for label, program in cases.items():
            with self.assertRaises(CheckJobError, msg=label):
                self.job(self.attested(program))
        with self.assertRaises(CheckJobError, msg="refused must carry exit 125"):
            self.job(self.attested(self.good(inspection="refused", real=None)))

    def test_a_refused_record_is_reported_with_its_words_and_becomes_unavailable(self) -> None:
        words = "/usr/bin/printf is owned by uid 1000, not root; make it owned by root."
        refused = {"path": self.ARGV[0], "real": None, "interpreter": None, "inspection": "refused"}

        def log(environment):
            output = words
            record = {
                "schema": 2, "input_digest": environment[check_jobs.DIGEST_ENV], "observed_digest": environment[check_jobs.DIGEST_ENV],
                "command_sha256": hashlib.sha256(environment[check_jobs.SOURCE_ENV].encode()).hexdigest(), "exit_code": 125, "timed_out": False,
                "output": output, "output_sha256": hashlib.sha256(output.encode()).hexdigest(), "network_isolated": True, "program": refused,
            }
            return check_jobs.RESULT_MARKER + json.dumps(record) + "\n"
        outcome = self.run_job(self.command, FakeCluster(self, self.state, log=log, exit_code=125), argv=self.ARGV)
        self.assertEqual((125, words), (outcome.exit_code, outcome.refusal))
        cluster = FakeCluster(self, self.state, log=log, exit_code=125)
        with patch.object(check_jobs, "new_api", return_value=cluster.api()):
            results = verification._run_checks_as_jobs(self.config, self.worktree, [CatalogCheck("o/r/lint", tuple(self.ARGV)), "never"], 60)  # noqa: SLF001 - drives the controller-side Job loop with a fake API
        self.assertEqual(1, len(results))
        self.assertEqual((self.command, False, 126), (results[0].command, results[0].passed, results[0].returncode))
        self.assertIn("The catalog check o/r/lint cannot run: " + words, results[0].output)
        self.assertIn("forgecommand policy set check o/r/lint", results[0].output)

    # -- the runner, in the pod
    def direct(self, command: str, program: "str | None", fs=None, kind: "str | None" = "auto"):
        """Run the runner against a temporary /workspace with Popen recorded (and made to fail so nothing is started)."""
        workspace = self.base / "workspace"
        workspace.mkdir(exist_ok=True)
        (workspace / "f.txt").write_text("f\n")
        calls: list = []

        def popen(argv, **kw):
            calls.append((list(argv), kw))
            raise OSError(2, "No such file or directory")
        output = io.StringIO()
        if kind == "auto":
            kind = "task" if program is None else "catalog"
        with patch.object(check_job_runner, "WORKSPACE", str(workspace)), patch.object(check_job_runner.subprocess, "Popen", popen), contextlib.redirect_stdout(output):
            code = check_job_runner.run(command, check_jobs.tree_digest(workspace), 10, isolation=lambda: (True, ""), program=program, fs=fs, kind=kind)
        record = json.loads(output.getvalue().split(check_jobs.RESULT_MARKER, 1)[1])
        return code, record, calls

    def test_a_task_string_runs_under_bash_with_program_null(self) -> None:
        code, record, calls = self.direct("echo hi", None)
        self.assertEqual((126, None, 2), (code, record["program"], record["schema"]))
        self.assertEqual(["/usr/bin/bash", "--noprofile", "--norc", "-c", "echo hi"], calls[0][0])
        self.assertIsNone(calls[0][1]["executable"])

    def test_the_runner_refuses_a_missing_or_contradictory_kind_before_spawning(self) -> None:
        argv_json = json.dumps(["/usr/bin/true"])
        cases = {
            "missing kind, task string": ("echo hi", None, None),
            "missing kind, catalog program": ("/usr/bin/true", argv_json, None),
            "unknown kind": ("echo hi", None, "other"),
            "catalog without a program": ("/usr/bin/true", None, "catalog"),
            "task with a program": ("/usr/bin/true", argv_json, "task"),
        }
        for label, (command, program, kind) in cases.items():
            with self.subTest(label), patch.object(check_job_runner.subprocess, "Popen", side_effect=AssertionError("Popen must not be called")) as popen:
                workspace = self.base / "workspace"
                workspace.mkdir(exist_ok=True)
                (workspace / "f.txt").write_text("f\n")
                output = io.StringIO()
                with patch.object(check_job_runner, "WORKSPACE", str(workspace)), contextlib.redirect_stdout(output):
                    code = check_job_runner.run(command, check_jobs.tree_digest(workspace), 10, isolation=lambda: (True, ""), program=program, fs=normal(), kind=kind)
                self.assertEqual(125, code)
                popen.assert_not_called()
                record = json.loads(output.getvalue().split(check_jobs.RESULT_MARKER, 1)[1])
                self.assertEqual((125, True), (record["exit_code"], record["network_isolated"]))
                self.assertIn("nothing was run", record["output"])

    def test_a_spawn_failure_is_recorded_as_126_and_is_never_a_pass(self) -> None:
        fs = normal()
        fs.file("/usr/bin/busybox")
        argv = ["/usr/bin/busybox", "x"]
        command = shlex.join(argv)
        code, record, calls = self.direct(command, json.dumps(argv), fs=fs)
        self.assertEqual((126, 2, 1), (code, record["schema"], len(calls)))
        self.assertEqual({"path": "/usr/bin/busybox", "real": "/usr/bin/busybox", "interpreter": None, "inspection": "passed"}, record["program"])
        outcome = check_jobs._verify_record(record, command=command, digest=record["input_digest"], exit_code=126, argv=argv)  # noqa: SLF001 - the controller's record check
        self.assertEqual((126, None), (outcome.exit_code, outcome.refusal))
        self.assertNotEqual(0, outcome.exit_code)  # verification passes a check only on exit code 0

    def test_the_runner_refuses_an_argv_that_is_not_the_command_and_runs_nothing(self) -> None:
        for command, program in (("/usr/bin/true x", json.dumps(["/usr/bin/true", "y"])), ("/usr/bin/true", "not json"), ("/usr/bin/true", json.dumps([])),
                                 ("/usr/bin/true", json.dumps(["/usr/bin/true", 3])), ("/usr/bin/true", json.dumps(["/usr/bin/true", ""])), ("x", json.dumps({"a": 1}))):
            code, record, calls = self.direct(command, program, fs=normal())
            self.assertEqual(([], 125, "refused"), (calls, code, record["program"]["inspection"]), program)
            self.assertIsNone(record["program"]["real"])
            self.assertTrue(record["network_isolated"])

    def test_the_runner_refuses_a_program_that_fails_inspection_and_runs_nothing(self) -> None:
        fs = normal()
        fs.file("/usr/bin/mine", uid=1000)
        for path, words in (("/usr/bin/mine", "owned by uid 1000, not root"), ("/opt/checks/tool", "must be installed under /usr"), ("/usr/bin/absent", "cannot be inspected")):
            code, record, calls = self.direct(shlex.join([path, "a"]), json.dumps([path, "a"]), fs=fs)
            self.assertEqual(([], 125), (calls, code))
            self.assertEqual({"path": path, "real": None, "interpreter": None, "inspection": "refused"}, record["program"])
            self.assertIn(words, record["output"])

    def test_a_passed_program_is_spawned_by_its_real_path_with_the_given_name_and_no_shell(self) -> None:
        fs = normal()
        fs.file("/usr/bin/busybox")
        fs.link("/usr/bin/ls2", "busybox")
        argv = ["/usr/bin/ls2", "-l"]
        code, record, calls = self.direct(shlex.join(argv), json.dumps(argv), fs=fs)
        self.assertEqual((["/usr/bin/ls2", "-l"], "/usr/bin/busybox"), (calls[0][0], calls[0][1]["executable"]))
        self.assertEqual({"path": "/usr/bin/ls2", "real": "/usr/bin/busybox", "interpreter": None, "inspection": "passed"}, record["program"])
        self.assertNotIn("bash", " ".join(calls[0][0]))
        self.assertEqual(check_job_runner._ENVIRONMENT, calls[0][1]["env"])  # noqa: SLF001 - the runner must spawn with its own fixed environment
        self.assertEqual((str(self.base / "workspace"), subprocess.DEVNULL), (calls[0][1]["cwd"], calls[0][1]["stdin"]))

    def test_an_interpreter_script_is_spawned_through_the_resolved_interpreter(self) -> None:
        fs = normal()
        fs.script("/usr/local/bin/s", "#!/usr/bin/env python3")
        fs.script("/usr/local/bin/d", "#!/usr/bin/true -x")
        code, record, calls = self.direct("/usr/local/bin/s a b", json.dumps(["/usr/local/bin/s", "a", "b"]), fs=fs)
        self.assertEqual((["python3", "/usr/local/bin/s", "a", "b"], "/usr/bin/python3.12"), (calls[0][0], calls[0][1]["executable"]))
        self.assertEqual({"path": "/usr/local/bin/s", "real": "/usr/local/bin/s", "interpreter": "/usr/bin/python3.12", "inspection": "passed"}, record["program"])
        code, record, calls = self.direct("/usr/local/bin/d q", json.dumps(["/usr/local/bin/d", "q"]), fs=fs)
        self.assertEqual((["/usr/bin/true", "-x", "/usr/local/bin/d", "q"], "/usr/bin/true"), (calls[0][0], calls[0][1]["executable"]))

    @unittest.skipUnless(all(os.lstat(p).st_uid == 0 and not os.lstat(p).st_mode & 0o022 for p in ("/", "/usr", "/usr/bin")) and os.path.exists("/usr/bin/printf"),
                         "the host's /usr/bin/printf is not admissible")
    def test_arguments_with_shell_characters_reach_the_program_literally_end_to_end(self) -> None:
        argv = ["/usr/bin/printf", "%s|", "it's", "$(id)", "a;b", "*", "x  y", "`id`", '"q"']
        outcome = self.run_job(shlex.join(argv), FakeCluster(self, self.state), argv=argv)
        self.assertEqual((0, None), (outcome.exit_code, outcome.refusal))
        self.assertEqual("it's|$(id)|a;b|*|x  y|`id`|\"q\"|", outcome.output)

    @unittest.skipUnless(os.path.exists("/usr/bin/printf"), "no /usr/bin/printf")
    def test_a_refusal_from_the_real_runner_stops_before_anything_runs(self) -> None:
        marker = self.worktree / "should-not-exist"
        argv = ["/usr/bin/definitely-not-installed", str(marker)]
        outcome = self.run_job(shlex.join(argv), FakeCluster(self, self.state), argv=argv)
        self.assertEqual(125, outcome.exit_code)
        self.assertIn("/usr/bin/definitely-not-installed cannot be inspected", outcome.refusal or "")
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
