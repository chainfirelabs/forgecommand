"""The two "key was exposed" procedures, run step by step as the guides write them (L-ROTATE-PROOF).

* ``docs/guides/administer-from-the-cli.md`` "If the credential key was exposed": a controller with a hosted API key, an SSH machine key, an authenticator and a callback signing
  secret, all sealed under ``<runtime>/state/credential-key``.  Each written step is run with the command the guide names; afterwards every stored value opens, the new values
  are sealed, a fresh process reads them, and a backup made before still holds the old sealed values (so the guide's "remove the backups made before" is needed).
* ``docs/operations/certificates.md`` "If the machine authority key was exposed": two enrolled machines, the listener and a model host's inference client certificate; the
  machines are revoked, the authority folder is moved away, a new authority is made, the machines are enrolled again and work can reach them, and nothing the old
  authority issued is left in the state directory.  Beside it, a Kubernetes cluster with a running pod: the cluster is not revoked, work is paused while the folder is moved,
  and after `resume` the next pod is told the new authority.

Real OpenSSL and ssh-keygen in a temporary controller root; the hosted API is the local fake provider on a scratch port.  No live controller, no real home."""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import UTC
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand import credentials as cred
from forgecommand import key_store
from forgecommand.config import Settings
from forgecommand.job_callbacks import JobCallbacks
from forgecommand.key_service import KeyService
from forgecommand.kube_adapter import build_machine_adapter
from forgecommand.kube_config import parse_config
from forgecommand.machine_ca import (
    AUTHORITY_DIRECTORY,
    MachineAuthority,
    MachineAuthorityError,
    database_has_issued,
    fingerprint_of,
)
from forgecommand.pull_adapter import job_directory, write_private
from forgecommand.worker.identity import WorkerIdentity
from tests import fast_fixtures
from tests.keys_world import SEEDED, SEEDED_NEW
from tests.pod_world import (
    CLUSTER,
    FakeClusterApi,
    PodListenerWorld,
    cluster_body,
    pod_environment,
)
from tests.test_key_cli import KeysCliWorld
from tests.test_machine_enrollment_cli import MachineCliWorld
from tests.worker_world import good_report

REPO = Path(__file__).resolve().parents[1]
LIFECYCLE = REPO / "docs" / "guides" / "administer-from-the-cli.md"
CERTIFICATES = REPO / "docs" / "operations" / "certificates.md"
GOOD = "plum orbit cascade lantern 91"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def section(path: Path, start: str, stop: str) -> str:
    text = path.read_text(encoding="utf-8")
    begin = text.index(start)
    return text[begin:text.index(stop, begin + len(start))]


def credential_section() -> str:
    return section(LIFECYCLE, "### If the credential key was exposed", "## Copy a backup off the machine")


def authority_section() -> str:
    return section(CERTIFICATES, "## If the machine authority key was exposed", "## On the Admin page")


def ssh_key(path: Path) -> str:
    from tests.ssh_world import generate_key
    generate_key(path)
    return path.read_text(encoding="utf-8")


@unittest.skipIf(shutil.which("ssh-keygen") is None, "ssh-keygen is not installed")
class CredentialKeyExposed(KeysCliWorld):
    """Steps 1-4 of "If the credential key was exposed", with one value of every kind the controller key seals."""

    def setUp(self) -> None:
        super().setUp()
        self.scratch = Path(tempfile.mkdtemp(prefix="rotate-"))
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.state = Path(Settings.from_root(self.root).database).parent
        # a hosted API key in use by a connection
        self.hosted = self.provider("openai-chat")
        self.cloud_on()
        self.add_key("hosted-one", SEEDED, "localhost")
        self.add_connection(self.hosted)
        # an SSH machine key
        self.old_ssh = ssh_key(self.scratch / "old-ssh")
        code, out, err = self.run_cli("secrets", "add", "ssh-one", "--purpose", "ssh", "--source", "encrypted", "--host", "ssh.example.test", "--key-file", str(self.scratch / "old-ssh"), "--yes")
        self.assertEqual(0, code, out + err)
        # an account with a password and an authenticator
        code, out, err = self.cli("account", "create", "Alex", "--role", "admin", "--yes")
        self.assertEqual(0, code, out + err)
        self.creds = cred.Credentials(self.db, state_dir=self.state, scrypt_n=16)
        issued = self.creds.issue_setup_code("Alex", actor="test")
        self.creds.sign_in_with_setup_code(issued["once"]["setup_code"], GOOD, None, remember=False, address="127.0.0.1")
        self.account_id = self.creds.lookup("Alex")["account_id"]
        self.creds.authenticator_begin(self.account_id, GOOD, actor="test")
        row = dict(self.db.query("SELECT * FROM authenticators WHERE account_id=?", (self.account_id,))[0])
        seed = cred.decrypt_seed(self.creds.key_file.load(), row, self.account_id)
        self.creds.authenticator_confirm(self.account_id, cred.totp_code(seed, cred.totp_step(self.creds.now())), actor="test")
        # a callback signing secret of an automation principal
        self.tokens.issue(principal_id="robot-cb", kind="automation", scopes=["read"], expires_in_seconds=3600, actor="tester")
        code, out, err = self.cli("principal", "callback", "enable", "--principal", "robot-cb", "--host", "receiver.example.test")
        self.assertEqual(0, code, out + err)
        self.old_callback = json.loads(out)["secret"]

    def callbacks(self) -> JobCallbacks:
        return JobCallbacks(self.db)

    def open_callback_secrets(self) -> list[str]:
        key = cred.ControllerKey(self.state).load()
        rows = self.db.query("SELECT secret_id,sealed_json FROM job_callback_secrets WHERE principal_id=? AND retired_at IS NULL AND (expires_at IS NULL OR expires_at>?)",
                             ("robot-cb", self.creds.now().astimezone(UTC).isoformat(timespec="seconds")))
        return [key_store.unseal(key, "job-callback:robot-cb", row["secret_id"], json.loads(row["sealed_json"])) for row in rows]

    def test_every_written_step_runs_and_every_stored_value_still_opens(self) -> None:
        words, gaps = credential_section(), []
        key_before = (self.state / cred.KEY_FILE_NAME).read_bytes()
        backup_dir = self.scratch / "backup-before"
        code, out, err = self.cli("backup", "create", "--dest", str(backup_dir))
        self.assertEqual(0, code, out + err)

        # step 2 (after step 1 made new values where they were issued): `forgecommand secrets list` names them, `forgecommand secrets rotate NAME` enters each
        self.assertIn("forgecommand secrets rotate NAME", words)
        code, out, err = self.run_cli("secrets", "list")
        self.assertEqual(0, code, out + err)
        self.assertIn("hosted-one", out)
        self.assertIn("ssh-one", out)
        self.hosted.accepted = [SEEDED_NEW]
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--yes", value=SEEDED_NEW)
        self.assertEqual(0, code, out + err)
        self.assertEqual("ROTATED", json.loads(out)["status"])
        self.hosted.key = SEEDED_NEW

        # an SSH key has several lines: at a terminal it cannot be typed, so the guide names the new key file with --key-file (piping it in also works)
        piped_ssh = ssh_key(self.scratch / "piped-ssh")
        with patch("sys.stdin.isatty", lambda: True, create=True), patch("getpass.getpass", lambda prompt="": piped_ssh.splitlines()[0]):
            code, out, err = self.cli("secrets", "rotate", "ssh-one", "--yes")
        self.assertNotEqual(0, code, "one typed line is not an SSH key")
        gaps += [] if re.search(r"`forgecommand secrets rotate NAME`.{0,120}--key-file [A-Z_]+", words, re.S) else ["the guide names an SSH key's new key file: forgecommand secrets rotate NAME --key-file FILE"]
        gaps += [] if re.search(r"pipe the file in with `< [A-Z_]+`", words) else ["the guide says piping the file in still works"]
        code, out, err = self.run_cli("secrets", "rotate", "ssh-one", "--yes", value=piped_ssh)
        self.assertEqual(0, code, out + err)
        new_ssh = ssh_key(self.scratch / "new-ssh")
        code, out, err = self.run_cli("secrets", "rotate", "ssh-one", "--key-file", str(self.scratch / "new-ssh"), "--yes")
        self.assertEqual(0, code, out + err)

        # the callback signing secret is sealed under the same key: the guide names the command that replaces it, with no overlap for the exposed one
        gaps += [] if "forgecommand principal callback rotate --principal PRINCIPAL --overlap 0" in words else ["the guide names the callback signing secret and its command"]
        code, out, err = self.cli("principal", "callback", "rotate", "--principal", "robot-cb", "--overlap", "0")
        self.assertEqual(0, code, out + err)
        new_callback = json.loads(out)["secret"]

        # step 3: the authenticator is cleared; the guide also says the password stops working and a setup code is shown
        gaps += [] if "password stops working" in words else ["step 3 says the password stops working too and a setup code is shown"]
        code, out, err = self.cli("account", "reset-password", "Alex", "--clear-authenticator", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertTrue(json.loads(out)["authenticator_cleared"])
        self.assertEqual([], self.db.query("SELECT 1 FROM authenticators WHERE account_id=?", (self.account_id,)))
        self.assertEqual([], self.db.query("SELECT 1 FROM password_credentials WHERE account_id=?", (self.account_id,)))

        # the key file was never replaced: new values are sealed under the same key (the guide's own caveat)
        self.assertEqual(key_before, (self.state / cred.KEY_FILE_NAME).read_bytes())
        self.assertIn("No command replaces `credential-key` itself yet", words)

        # a fresh process (a restart) opens every stored value, and only the new ones
        fresh = KeyService(self.db, state_dir=self.state)
        self.assertEqual(SEEDED_NEW, fresh.store.resolve("hosted-one").value.reveal())
        self.assertIn(new_ssh.strip().splitlines()[1], fresh.store.resolve("ssh-one", purpose="ssh").value.reveal())
        self.assertEqual([new_callback], self.open_callback_secrets())
        code, out, err = self.run_cli("secrets", "test", "hosted-one")
        self.assertEqual(0, code, out + err)
        # retired versions keep no ciphertext in the live database
        self.assertEqual([], self.db.query("SELECT 1 FROM api_key_versions WHERE state<>'CURRENT' AND ciphertext_hex IS NOT NULL"))
        self.assertEqual([], self.db.query("SELECT 1 FROM job_callback_secrets WHERE secret_id IN (SELECT secret_id FROM job_callback_secrets WHERE retired_at IS NULL) AND expires_at IS NOT NULL AND expires_at>?",
                                           (self.creds.now().astimezone(UTC).isoformat(timespec="seconds"),)))

        # step 4: the backup made before still holds the old sealed values, and the unchanged key opens them: it must be removed, as the guide says
        self.assertIn("remove the backups made before the exposure", words)
        database = next(backup_dir.rglob("*.db")) if any(backup_dir.rglob("*.db")) else next(path for path in backup_dir.rglob("*") if path.is_file() and path.suffix in {".sqlite", ".sqlite3", ".db"})
        with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as old:
            old.row_factory = sqlite3.Row
            sealed = old.execute("SELECT version_id,enc_version,nonce_hex,ciphertext_hex,tag_hex FROM api_key_versions WHERE name='hosted-one' AND ciphertext_hex IS NOT NULL").fetchone()
            self.assertIsNotNone(sealed)
            opened = key_store.unseal(cred.ControllerKey(self.state).load(), "hosted-one", sealed["version_id"],
                                      {"enc_version": sealed["enc_version"], "nonce_hex": sealed["nonce_hex"], "ciphertext_hex": sealed["ciphertext_hex"], "tag_hex": sealed["tag_hex"]})
            self.assertEqual(SEEDED, opened)
        code, out, err = self.cli("backup", "create", "--dest", str(self.scratch / "backup-after"))
        self.assertEqual(0, code, out + err)
        self.assertEqual([], gaps, "what the guide must say")

    def test_the_guide_names_every_kind_of_value_the_key_seals(self) -> None:
        words = credential_section()
        for kind in ("stored key", "SSH", "authenticator", "callback"):
            self.assertIn(kind, words)


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class MachineAuthorityExposed(MachineCliWorld):
    """The steps of "If the machine authority key was exposed", with enrolled machines and with a Kubernetes cluster."""

    def enroll_as(self, machine_id: str, folder: str) -> WorkerIdentity:
        issued = self.controller.create_enrollment_code(machine_id, actor="test-admin")
        identity = WorkerIdentity(self.state_dir.parent / folder)
        answer = self.controller.enrollment.enroll(issued["code"], identity.make_request(), good_report())
        identity.store_authority(answer["authority_pem"], issued["authority_fingerprint"])
        identity.store_certificate(answer["certificate_pem"])
        return identity

    def test_every_written_step_runs_and_leaves_nothing_from_the_old_authority(self) -> None:
        words, gaps = authority_section(), []
        authority_dir = Path(self.controller.settings.database).parent / AUTHORITY_DIRECTORY
        old = {name: self.enroll_as(name, f"identity-{name}") for name in ("machine-one", "machine-two")}
        authority = MachineAuthority(authority_dir.parent)
        authority.server_credentials(["worker.example.test"])
        authority.inference_client_credentials("model-host")
        old_fingerprint = authority.fingerprint()
        old_certificates = {name: fingerprint_of(identity.certificate_path.read_text()) for name, identity in old.items()}

        # step 1: list, then revoke each machine with the flags the guide shows
        self.assertIn('forgecommand machine revoke --machine-id "<machine-id>" --actor "<your-name>" --reason "authority key exposed"', words)
        code, out, err = self.cli("machine", "list")
        self.assertEqual(0, code, out + err)
        for name in old:
            code, out, err = self.cli("machine", "revoke", "--machine-id", name, "--actor", "test-admin", "--reason", "authority key exposed", json_output=False)
            self.assertEqual(0, code, out + err)
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_certificates WHERE state='CURRENT'"))
        for name, sha in old_certificates.items():
            if sha:
                with self.assertRaises(Exception):
                    self.controller.enrollment.authenticate(sha)

        # step 3: the controller is stopped and the folder moved out of the state directory
        kept = Path(tempfile.mkdtemp(prefix="old-authority-"))
        self.addCleanup(shutil.rmtree, kept, True)
        shutil.move(str(authority_dir), str(kept / AUTHORITY_DIRECTORY))

        # step 4: the first enrollment creates a new authority with a new fingerprint; the same machine id cannot be enrolled again
        with self.assertRaises(Exception) as caught:
            self.controller.create_enrollment_code("machine-one", actor="test-admin")
        self.assertIn("already enrolled", str(caught.exception))
        gaps += [] if "new machine ID" in words else ["the guide says a revoked machine is enrolled again under a new machine ID"]
        new = {name: self.enroll_as(f"{name}-2", f"identity-{name}-new") for name in old}
        new_fingerprint = MachineAuthority(authority_dir.parent).fingerprint()
        self.assertNotEqual(old_fingerprint, new_fingerprint)

        # the new machines are accepted; work can reach them (the controller authenticates their certificate)
        for name, identity in new.items():
            sha = fingerprint_of(identity.certificate_path.read_text())
            if sha:
                self.assertEqual(f"{name}-2", self.controller.enrollment.authenticate(sha)["machine_id"])

        # step 3 and 4: what the old authority issued to this controller went with the folder: the listener and inference client are issued afresh on first use
        code, out, err = self.cli("certificates", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertNotIn(old_fingerprint, out)
        listed = json.loads(self.cli("certificates", "list")[1])
        ids = [row["id"] for row in listed["certificates"]]
        self.assertFalse([item for item in ids if item.startswith("inference-client:")], "the old inference client certificate moved out with the folder")
        # the renewal step the guide used to give: with no listener file there is nothing to renew, so the command refuses
        code, out, err = self.cli("certificates", "renew", "listener", "--plan", json_output=False)
        self.assertNotEqual(0, code, out + err)
        # the listener and the inference client are issued afresh, by the new authority, on first use
        fresh = MachineAuthority(authority_dir.parent)
        fresh.server_credentials(["worker.example.test"])
        fresh.inference_client_credentials("model-host")
        rows = {row["id"]: row for row in json.loads(self.cli("certificates", "list")[1])["certificates"]}
        self.assertIn("listener", rows)
        self.assertIn("inference-client:model-host", rows)
        self.assertIn(new_fingerprint, json.dumps(rows))
        self.assertFalse([item for item in rows if item.startswith("inference-client:machine-")], "no client certificate for an old machine ID")
        # step 6: doctor runs and reports no certificate problem
        code, out, err = self.cli("doctor")
        report = json.dumps(json.loads(out)) if out.strip().startswith("{") else out + err
        self.assertNotIn(old_fingerprint, report)
        self.assertNotRegex(report, r"certificate[^\"]*(EXPIRED|UNREADABLE)")
        gaps += [] if "forgecommand certificates list` shows the `machine-ca` row with the new fingerprint" in words and "forgecommand doctor" in words else ["step 5 says how to check"]
        gaps += [] if 'forgecommand setup endpoint tls "<endpoint-id>" --machine "<new-machine-id>"' in words else ["a model host's endpoints move to its new ID"]
        # nothing under the state directory still holds the old authority
        state = authority_dir.parent
        pem = (kept / AUTHORITY_DIRECTORY / "authority.crt").read_text(encoding="utf-8").strip()
        body = "".join(pem.splitlines()[1:-1])
        leftovers = [str(path.relative_to(state)) for path in state.rglob("*") if path.is_file() and path.stat().st_size < 2_000_000 and body[:64] in path.read_text(encoding="utf-8", errors="ignore").replace("\n", "")]
        self.assertEqual([], leftovers)
        gaps += [] if "certificates renew ID --plan" not in words else ["nothing is left to renew: the listener and inference client files moved out with the folder"]
        self.assertEqual([], gaps, "what the guide must say")

    # ---- the same steps with a Kubernetes cluster beside an enrolled machine
    def offer_cluster_step(self, adapter: Any, job_id: str) -> None:
        runtime = self.controller.settings.runtime_dir
        directory = job_directory(runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        (directory / "artifacts").mkdir(mode=0o700, exist_ok=True)
        digest, size = write_private(directory / "inputs" / "packet", b'{"packet": true}')
        with self.db.transaction() as connection:
            adapter.create_job(connection, job_id=job_id, kind="MACHINE_TEST", machine_id=CLUSTER, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model",
                               base_sha="a" * 40, packet_sha256=digest, inputs=[{"name": "packet", "sha256": digest, "bytes": size}], documents_delivered=False)

    def test_a_kubernetes_cluster_is_not_revoked_and_its_new_pods_trust_the_new_authority(self) -> None:
        words, gaps = authority_section(), []
        authority_dir = Path(self.controller.settings.database).parent / AUTHORITY_DIRECTORY
        self.enroll_as("machine-one", "identity-machine-one")
        api = FakeClusterApi()
        adapter = build_machine_adapter(self.controller, api_factory=lambda *_: api)
        config = parse_config(cluster_body(isolation="sandbox"))
        self.controller.clusters.add(CLUSTER, config, actor="test-admin", reason="test")
        approval = {"trust_zone": "restricted", "repositories": ["acme/app"], "concurrency": 2, "network_zone": "private-lan", "approved_by": "test-admin", "approved_at": "t",
                    "isolation": config.isolation, "config_version": 1, "config_digest": config.digest}
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PASSED',state='APPROVED' WHERE machine_id=?", (json.dumps(approval), CLUSTER))
        # a pod is running a step: it was told the old authority and redeemed its credential for a job certificate
        self.offer_cluster_step(adapter, "mt-pod-1")
        self.assertTrue(adapter.launch_pod("mt-pod-1"))
        old_fingerprint = pod_environment(api.created[-1], "FORGECOMMAND_POD_AUTHORITY_FINGERPRINT")
        pod = WorkerIdentity(self.state_dir.parent / "identity-pod")
        adapter.tokens.redeem(pod_environment(api.created[-1], "FORGECOMMAND_POD_TOKEN"), pod.make_request(), pod_name="fc-job-pod-abcde", pod_uid="uid-pod", source="127.0.0.1",
                              verify_pod=None)
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM machine_certificates WHERE state='CURRENT' AND job_id='mt-pod-1'")))

        # step 1: `machine list` marks the cluster's row; the guide says to skip it, so only the enrolled machine is revoked
        code, out, err = self.cli("machine", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn(f"- {CLUSTER}: no name (Kubernetes cluster)", out, "the person can tell which rows to skip")
        self.assertIn("- machine-one: no name (enrolled, no manifest yet)", out)
        gaps += [] if "a Kubernetes cluster is not revoked" in words and "marked `Kubernetes cluster`" in words else ["step 1 says which rows of `machine list` to skip (a Kubernetes cluster is not revoked)"]
        code, out, err = self.cli("machine", "revoke", "--machine-id", "machine-one", "--actor", "test-admin", "--reason", "authority key exposed", json_output=False)
        self.assertEqual(0, code, out + err)

        # step 2: pause, and let the running step finish (its certificate ends two minutes after it finished)
        gaps += [] if "`forgecommand pause`" in words and "forgecommand task cancel" in words else ["step 2 pauses new work and lets running steps finish or cancels them"]
        code, out, err = self.cli("pause", json_output=False)
        self.assertEqual(0, code, out + err)
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='ACCEPTED' WHERE job_id='mt-pod-1'")
            connection.execute("UPDATE worker_jobs SET state='FINISHED',manifest_json='{}',manifest_digest='" + "0" * 64 + "',finished_at='2000-01-01T00:00:00+00:00' WHERE job_id='mt-pod-1'")
        adapter.reap()
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_certificates WHERE state='CURRENT'"))

        # step 3: the controller is stopped and the folder moved out of the state directory
        kept = Path(tempfile.mkdtemp(prefix="old-authority-"))
        self.addCleanup(shutil.rmtree, kept, True)
        shutil.move(str(authority_dir), str(kept / AUTHORITY_DIRECTORY))

        # step 4: start, resume; the next pod is told the new authority by itself, and the cluster was never revoked
        gaps += [] if "`forgecommand resume`" in words and "New Kubernetes pods trust the new authority by themselves" in words else ["step 4 resumes and says new pods trust the new authority by themselves"]
        code, out, err = self.cli("resume", json_output=False)
        self.assertEqual(0, code, out + err)
        self.offer_cluster_step(adapter, "mt-pod-2")
        self.assertTrue(adapter.launch_pod("mt-pod-2"))
        new_fingerprint = pod_environment(api.created[-1], "FORGECOMMAND_POD_AUTHORITY_FINGERPRINT")
        self.assertEqual(MachineAuthority(authority_dir.parent).fingerprint(), new_fingerprint)
        self.assertNotEqual(old_fingerprint, new_fingerprint)
        self.assertEqual("APPROVED", self.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (CLUSTER,))[0]["state"])

        # step 5 is for enrolled machines only
        gaps += [] if "This step is for enrolled machines only" in words else ["step 5 says it covers enrolled machines only"]
        # the written order: pause before the folder is moved, resume after the controller starts
        order = [words.find(text) for text in ("forgecommand machine revoke", "`forgecommand pause`", "move the `machine-ca` folder", "`forgecommand resume`", "forgecommand machine code create")]
        gaps += [] if -1 not in order and order == sorted(order) else [f"the steps are written in this order: revoke, pause, move, resume, enroll again (found at {order})"]
        self.assertEqual([], gaps, "what the guide must say")


class PodCertificatesAndANewAuthority(PodListenerWorld):
    """A pod's job certificate lives for one step's lease, and every new pod is told the authority's fingerprint when it is launched: so outstanding pod certificates do not
    keep a new authority from being made.  A machine's own certificate still does (that is a restore that forgot the folder)."""

    def move_authority(self) -> None:
        kept = Path(tempfile.mkdtemp(prefix="old-authority-"))
        self.addCleanup(shutil.rmtree, kept, True)
        shutil.move(str(self.authority.root), str(kept / AUTHORITY_DIRECTORY))

    def restarted_authority(self) -> MachineAuthority:
        """The authority as a restarted controller builds it: it asks the database whether it issued certificates."""
        return MachineAuthority(self.state, has_issued=database_has_issued(self.db))

    def test_a_pods_job_certificate_does_not_keep_a_new_authority_from_being_made(self) -> None:
        self.add_cluster()
        self.redeemed()
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM machine_certificates WHERE state='CURRENT' AND job_id IS NOT NULL")), "the pod holds a current job certificate")
        old = self.authority.fingerprint()
        self.move_authority()
        authority = self.restarted_authority()
        adapter = self.cluster_adapter(authority)
        self.offer_untokened_job("mt-pod-2")
        self.assertTrue(adapter.launch_pod("mt-pod-2"))
        told = pod_environment(self.cluster_api.created[-1], "FORGECOMMAND_POD_AUTHORITY_FINGERPRINT")
        self.assertEqual(authority.fingerprint(), told, "the next pod is told the new authority's fingerprint")
        self.assertNotEqual(old, told)

    def test_a_machines_current_certificate_still_gets_the_refusal(self) -> None:
        self.enroll()
        self.add_cluster()
        self.redeemed()
        self.move_authority()
        with self.assertRaises(MachineAuthorityError) as caught:
            self.restarted_authority().ensure()
        self.assertIn("revoke the machines first (forgecommand machine revoke)", str(caught.exception))
        self.assertIn("Nothing was created.", str(caught.exception))
        self.assertFalse((self.state / AUTHORITY_DIRECTORY / "authority.key").exists())


if __name__ == "__main__":
    unittest.main()
