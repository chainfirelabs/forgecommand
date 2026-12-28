"""``forgecommand certificates list | renew | replace`` (SOL-MAX H-05 slices h05f1 and h05f2): real OpenSSL in a temporary controller root, an injected clock, no live controller.

Replace uses the real TLS servers on 127.0.0.1 that the pinning tests use (connections to the private test address are redirected), never a real network."""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from unittest.mock import patch

from forgecommand import certificates_cli, cli, model_change as mc
from forgecommand import setup_endpoint
from forgecommand.config import Settings
from forgecommand.inference_policy import checked_opener
from forgecommand.machine_ca import MachineAuthority, MachineAuthorityError, fingerprint_of
from tests import fast_fixtures
from tests import test_setup_endpoint_pinning as pinning
from tests.test_front_certificate import ADDRESS, make_request
from tests.test_setup_endpoint import BASE_CONFIG

HOST = "model-host"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

CONFIG = {
    "schema_version": "1.0", "rollout_mode": "SHADOW", "repository_registry": "config/repositories.json", "policy_profiles": "config/policies.json",
    "retry_policy": "config/retry-policy.json", "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
    "omp_execution": {"schema_version": "1.0", "transport": "acp", "protocol_version": 1, "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"},
}


def snapshot(root: Path) -> dict[str, bytes | None]:
    return {str(path.relative_to(root)): (path.read_bytes() if path.is_file() else None) for path in sorted(root.rglob("*"))}


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "config").mkdir()
        self.write_config(CONFIG)
        self.state = Path(Settings.from_root(self.root).database).parent
        self.now = datetime.now(UTC)

    def write_config(self, body: dict) -> None:
        (self.root / "config" / "controller.json").write_text(json.dumps(body, indent=2) + "\n")

    @property
    def settings(self) -> Settings:
        return Settings.from_root(self.root)

    def issue_everything(self) -> MachineAuthority:
        authority = MachineAuthority(self.state)
        authority.ensure()
        authority.server_credentials(["worker.example.test"])
        authority.inference_client_credentials(HOST)
        authority.issue_front(make_request(), HOST, ADDRESS, 8443, "grant-1")
        self.now = datetime.now(UTC)          # certificates start at OpenSSL's clock: judge them from a moment after they were made
        return authority

    def rows(self, *, days: float = 0) -> dict[str, dict]:
        listed = certificates_cli.list_certificates(self.settings, now=self.now + timedelta(days=days))
        return {row["id"]: row for row in listed["certificates"]}

    def refusal(self, identifier: str) -> str:
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            certificates_cli.plan_renewal(self.settings, identifier, now=self.now)
        return str(caught.exception)


class FreshInstall(World):
    def test_renewing_a_listener_certificate_that_was_never_made_says_so_plainly(self) -> None:
        text = self.refusal("listener")
        self.assertIn("There is no worker listener certificate yet", text)
        self.assertIn("normal on a fresh install", text)
        self.assertIn("start the worker listener once", text)
        self.assertNotIn("is stored", text)


class Listing(World):
    def test_every_kind_is_listed_with_subject_fingerprint_and_days_left(self) -> None:
        self.issue_everything()
        rows = self.rows()
        self.assertEqual({"machine-ca", "listener", f"inference-client:{HOST}", f"front:{HOST}"}, set(rows))
        for row in rows.values():
            self.assertEqual("OK", row["state"], row)
            self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(row["subject"])
        self.assertEqual(fingerprint_of(MachineAuthority(self.state).certificate_pem()), rows["machine-ca"]["sha256"])
        self.assertIn(rows[f"inference-client:{HOST}"]["days_left"], (29, 30))
        self.assertIn(rows["listener"]["days_left"], (89, 90))

    def test_a_certificate_with_under_a_third_of_its_life_left_says_renew_soon(self) -> None:
        self.issue_everything()
        rows = self.rows(days=21)          # a 30-day certificate has 9 days left; the 90-day listener still has 69
        self.assertEqual("RENEW SOON", rows[f"inference-client:{HOST}"]["state"])
        self.assertEqual("RENEW SOON", rows[f"front:{HOST}"]["state"])
        self.assertEqual("OK", rows["listener"]["state"])

    def test_a_certificate_past_its_end_says_expired(self) -> None:
        self.issue_everything()
        rows = self.rows(days=31)
        self.assertEqual("EXPIRED", rows[f"inference-client:{HOST}"]["state"])
        self.assertLessEqual(rows[f"inference-client:{HOST}"]["days_left"], 0)
        self.assertEqual("OK", rows["listener"]["state"])
        self.assertEqual("RENEW SOON", self.rows(days=65)["listener"]["state"])
        self.assertEqual("EXPIRED", self.rows(days=91)["listener"]["state"])

    def test_a_file_that_cannot_be_read_is_listed_unreadable_with_its_path(self) -> None:
        self.issue_everything()
        broken = self.state / "machine-ca" / "listener.crt"
        broken.write_text("not a certificate")
        row = self.rows()["listener"]
        self.assertEqual("UNREADABLE", row["state"])
        self.assertIn(str(broken), row["note"])
        self.assertIn("listener", certificates_cli.list_certificates(self.settings, now=self.now)["needs_attention"])

    def test_an_expired_pin_names_the_replace_command_in_next_and_in_the_text_output(self) -> None:
        authority = MachineAuthority(self.state)
        authority.ensure()
        pem = authority.certificate_pem()
        sha = fingerprint_of(pem)
        trust = self.state / "inference-trust"
        trust.mkdir()
        (trust / f"{sha}.pem").write_text(pem)
        later = self.now + timedelta(days=4000)
        listed = certificates_cli.list_certificates(self.settings, now=later)
        self.assertIn(f"pin:{sha}", listed["needs_attention"])
        line = f"Replace the pinned certificate pin:{sha} with: forgecommand certificates replace pin:{sha} --plan, with one of --fingerprint, --pem, --ca-pem or --discover --accept-first-use"
        self.assertIn(line, listed["next"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            with patch.object(certificates_cli, "datetime", wraps=datetime) as fake:
                fake.now.return_value = later
                cli.main(["--root", str(self.root), "certificates", "list"])
        self.assertIn(f"certificates replace pin:{sha} --plan", out.getvalue())

    def test_a_pin_is_listed_by_fingerprint_and_an_unreadable_pin_is_named(self) -> None:
        authority = MachineAuthority(self.state)
        authority.ensure()
        pem = authority.certificate_pem()
        trust = self.state / "inference-trust"
        trust.mkdir()
        digest = fingerprint_of(pem)
        (trust / f"{digest}.pem").write_text(pem)
        (trust / ("0" * 64 + ".pem")).write_text("garbage")
        rows = self.rows()
        self.assertEqual("OK", rows[f"pin:{digest}"]["state"])
        self.assertEqual(digest, rows[f"pin:{digest}"]["sha256"])
        self.assertEqual("UNREADABLE", rows["pin:" + "0" * 64]["state"])
        self.assertIn(str(trust / ("0" * 64 + ".pem")), rows["pin:" + "0" * 64]["note"])

    def test_a_pin_names_the_endpoint_that_uses_it(self) -> None:
        authority = MachineAuthority(self.state)
        authority.ensure()
        pem = authority.certificate_pem()
        digest = fingerprint_of(pem)
        trust = self.state / "inference-trust"
        trust.mkdir()
        (trust / f"{digest}.pem").write_text(pem)
        body = dict(CONFIG)
        body["inference_network_policy"] = {"private_targets": ["10.42.0.9"], "tls": [{"address": "10.42.0.9", "port": 8443, "mode": "pinned", "pin_sha256": digest}]}
        body["inference_primary_url"] = "https://10.42.0.9:8443/v1"
        body["inference_primary_endpoint_id"] = "example-endpoint"
        self.write_config(body)
        row = self.rows()[f"pin:{digest}"]
        self.assertTrue(any("10.42.0.9:8443 (example-endpoint)" == item for item in row["used_by"]), row)

    def test_a_missing_authority_is_reported_and_listing_creates_nothing(self) -> None:
        before = snapshot(self.root)
        row = self.rows()["machine-ca"]
        self.assertEqual("NOT CREATED YET", row["state"])
        self.assertEqual(before, snapshot(self.root))

    def test_listing_changes_no_file_when_everything_exists(self) -> None:
        self.issue_everything()
        before = snapshot(self.root)
        self.rows(days=21)
        self.assertEqual(before, snapshot(self.root))


class Renewing(World):
    def renew(self, identifier: str, *, actor: str = "example-operator") -> dict:
        plan = certificates_cli.plan_renewal(self.settings, identifier, now=self.now)
        return certificates_cli.confirm_renewal(self.settings, identifier, plan["digest"], actor=actor, now=self.now)

    def test_the_plan_names_what_changes_and_changes_nothing(self) -> None:
        self.issue_everything()
        before = snapshot(self.root)
        plan = certificates_cli.plan_renewal(self.settings, "listener", now=self.now)
        self.assertEqual(self.rows()["listener"]["sha256"], plan["current_sha256"])
        self.assertIn("same names", plan["what_changes"])
        self.assertTrue(plan["what_keeps_working"])
        self.assertRegex(plan["digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(before, snapshot(self.root))

    def test_renewing_the_listener_changes_its_fingerprint_and_keeps_its_names(self) -> None:
        self.issue_everything()
        old = self.rows()["listener"]["sha256"]
        done = self.renew("listener")
        self.assertEqual("RENEWED", done["status"])
        self.assertEqual(old, done["old_sha256"])
        self.assertNotEqual(old, done["new_sha256"])
        self.assertEqual(done["new_sha256"], self.rows()["listener"]["sha256"])
        self.assertEqual(["worker.example.test"], MachineAuthority(self.state).listener_names())

    def test_renewing_an_inference_client_stages_the_new_certificate_and_leaves_the_one_in_use(self) -> None:
        self.issue_everything()
        identifier = f"inference-client:{HOST}"
        old = self.rows()[identifier]["sha256"]
        done = self.renew(identifier)
        self.assertEqual("STAGED", done["status"])
        self.assertEqual(old, done["old_sha256"])
        self.assertNotEqual(old, done["new_sha256"])
        self.now = datetime.now(UTC)
        row = self.rows()[identifier]
        self.assertEqual(old, row["sha256"])                                  # the certificate in use did not change
        self.assertEqual(done["new_sha256"], row["staged_sha256"])
        self.assertIn("renewal staged, waiting for the model host", row["note"])
        self.assertIn(row["staged_not_after"], row["note"])
        self.assertEqual(done["not_after"], row["staged_not_after"])
        self.assertEqual(1, len([key for key in self.rows() if key.startswith("inference-client:")]))      # one row per host
        authority = MachineAuthority(self.state)
        self.assertEqual(done["staged_serial"], authority.inference_client_staged_serial(HOST))
        self.assertEqual(old, self.rows()[identifier]["sha256"])
        authority.inference_client_credentials(HOST)      # the one in use is still current, so nothing is issued
        self.assertEqual(old, self.rows()[identifier]["sha256"])

    def test_the_confirm_words_say_staged_serial_fingerprint_next_report_and_that_the_old_one_is_not_withdrawn(self) -> None:
        self.issue_everything()
        done = self.renew(f"inference-client:{HOST}")
        words = done["note"]
        for part in ("staged", done["staged_serial"], done["new_sha256"], "next report", "keeps working", "does not withdraw the old certificate", "machine show"):
            self.assertIn(part, words)

    def test_the_audit_record_notes_staged_and_the_staged_fingerprint(self) -> None:
        self.issue_everything()
        done = self.renew(f"inference-client:{HOST}")
        record = json.loads(Path(done["record"]).read_text())
        self.assertEqual(("completed", True, done["new_sha256"], done["staged_serial"], done["old_sha256"]),
                         (record["status"], record["staged"], record["staged_sha256"], record["staged_serial"], record["old_sha256"]))

    def test_the_plan_for_an_inference_client_does_not_claim_uninterrupted_service(self) -> None:
        self.issue_everything()
        plan = certificates_cli.plan_renewal(self.settings, f"inference-client:{HOST}", now=self.now)
        text = (plan["what_changes"] + " " + plan["what_keeps_working"]).lower()
        for claim in ("connections keep working", "uninterrupted", "so connections", "accepts any certificate"):
            self.assertNotIn(claim, text)
        for part in ("staged", "next report", "does not revoke the old certificate", "not replaced by this step"):
            self.assertIn(part, text)

    def test_a_second_renewal_is_refused_while_a_good_one_waits_at_the_plan_and_at_the_confirm(self) -> None:
        self.issue_everything()
        identifier = f"inference-client:{HOST}"
        plan = certificates_cli.plan_renewal(self.settings, identifier, now=self.now)            # made before the first renewal: its digest still matches the unchanged active certificate
        self.renew(identifier)
        self.now = datetime.now(UTC)
        before = snapshot(self.root)
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            certificates_cli.plan_renewal(self.settings, identifier, now=self.now)
        self.assertEqual("CERTIFICATES_RENEW_WAITING", caught.exception.code)
        for part in ("already waiting", "certificates list", "machine show", "Nothing was changed"):
            self.assertIn(part, str(caught.exception))
        with self.assertRaises(mc.ModelChangeRefusal) as again:
            certificates_cli.confirm_renewal(self.settings, identifier, plan["digest"], actor="example-operator", now=self.now)
        self.assertEqual("CERTIFICATES_RENEW_WAITING", again.exception.code)
        self.assertEqual({name: data for name, data in before.items() if "certificate-changes" not in name},
                         {name: data for name, data in snapshot(self.root).items() if "certificate-changes" not in name})

    def test_a_staged_file_that_is_not_good_is_replaced_by_the_next_renewal(self) -> None:
        self.issue_everything()
        identifier = f"inference-client:{HOST}"
        staged = self.state / "machine-ca" / "inference-clients" / f"{HOST}.pem.staged"
        staged.write_text("not a certificate")
        row = self.rows()[identifier]
        self.assertNotIn("staged_not_after", row)
        self.assertIn("not usable", row["staged_problem"])
        done = self.renew(identifier)
        self.assertEqual("STAGED", done["status"])
        self.assertIn("BEGIN CERTIFICATE", staged.read_text())

    def test_the_list_points_to_the_waiting_renewal_and_suggests_a_new_one_only_once_the_staged_one_is_no_longer_good(self) -> None:
        self.issue_everything()
        identifier = f"inference-client:{HOST}"
        self.renew(identifier)
        listed = certificates_cli.list_certificates(self.settings, now=datetime.now(UTC))
        self.assertFalse([step for step in listed["next"] if "certificates renew" in step and identifier in step])
        self.assertTrue([step for step in listed["next"] if "staged" in step and "machine show" in step])
        later = certificates_cli.list_certificates(self.settings, now=datetime.now(UTC) + timedelta(days=21))          # the staged one has under a third of its life left too: not good (S5)
        row = {row["id"]: row for row in later["certificates"]}[identifier]
        self.assertEqual("RENEW SOON", row["state"])
        self.assertNotIn("staged_not_after", row)
        self.assertIn("not usable", row["staged_problem"])
        self.assertTrue([step for step in later["next"] if "certificates renew" in step and identifier in step])

    def test_a_confirm_writes_an_audit_record_with_both_fingerprints(self) -> None:
        self.issue_everything()
        done = self.renew("listener", actor="example-operator")
        record = json.loads(Path(done["record"]).read_text())
        self.assertEqual(Path(self.settings.runtime_dir) / "certificate-changes", Path(done["record"]).parent.parent)
        self.assertEqual(("certificates renew", "example-operator", "listener", done["old_sha256"], done["new_sha256"]),
                         (record["action"], record["actor"], record["id"], record["old_sha256"], record["new_sha256"]))
        self.assertTrue(record["at"] and record["plan_digest"])
        self.assertRegex(Path(done["record"]).parent.name, r"^certificate-change_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")      # FC-NOFILE N1: no digest or hex in the name
        self.assertNotIn(record["plan_digest"][:12], Path(done["record"]).parent.name)

    def test_a_stale_digest_is_refused_and_nothing_changes(self) -> None:
        self.issue_everything()
        plan = certificates_cli.plan_renewal(self.settings, "listener", now=self.now)
        self.renew("listener")                      # the certificate changes after the plan was read
        before = snapshot(self.root)
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            certificates_cli.confirm_renewal(self.settings, "listener", plan["digest"], actor="example-operator", now=self.now)
        self.assertEqual("CERTIFICATES_PLAN_STALE", caught.exception.code)
        self.assertEqual(before, snapshot(self.root))

    def test_a_malformed_digest_and_a_missing_actor_are_refused(self) -> None:
        self.issue_everything()
        for digest, actor, code in (("abc", "example-operator", "CERTIFICATES_DIGEST"), ("0" * 64, "", "CERTIFICATES_ACTOR")):
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                certificates_cli.confirm_renewal(self.settings, "listener", digest, actor=actor, now=self.now)
            self.assertEqual(code, caught.exception.code)

    def test_the_authority_is_not_renewable_and_the_words_say_why(self) -> None:
        self.issue_everything()
        text = self.refusal("machine-ca")
        self.assertIn("enroll again", text)
        self.assertIn("Nothing was changed", text)

    def test_a_front_certificate_is_the_model_hosts_to_renew(self) -> None:
        self.issue_everything()
        text = self.refusal(f"front:{HOST}")
        self.assertIn("worker", text)
        self.assertIn("grant", text)

    def records(self) -> list[dict]:
        return [json.loads(path.read_text()) for path in sorted((Path(self.settings.runtime_dir) / "certificate-changes").glob("*/record.json"))]

    def test_the_record_is_pending_while_the_renewal_runs_and_completed_after(self) -> None:
        self.issue_everything()
        seen: list[list[dict]] = []
        real = MachineAuthority.renew_listener

        def watching(authority: MachineAuthority, **kwargs):
            seen.append(self.records())
            return real(authority, **kwargs)
        with patch.object(MachineAuthority, "renew_listener", watching):
            done = self.renew("listener")
        self.assertEqual(["pending"], [item["status"] for item in seen[0]])
        self.assertIsNone(seen[0][0]["new_sha256"])
        (record,) = self.records()
        self.assertEqual(("completed", done["new_sha256"]), (record["status"], record["new_sha256"]))

    def test_a_renewal_that_fails_leaves_a_failed_record_never_none(self) -> None:
        self.issue_everything()

        def failing(authority: MachineAuthority, **kwargs):
            raise MachineAuthorityError("openssl is not available")
        with patch.object(MachineAuthority, "renew_listener", failing), self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.renew("listener")
        self.assertEqual("CERTIFICATES_RENEW_FAILED", caught.exception.code)
        (record,) = self.records()
        self.assertEqual("failed", record["status"])
        self.assertIn("openssl", record["error"])

    def test_the_digest_is_checked_again_once_the_lock_is_held(self) -> None:
        self.issue_everything()
        plan = certificates_cli.plan_renewal(self.settings, "listener", now=self.now)
        real = MachineAuthority.renew_listener

        def raced(authority: MachineAuthority, **kwargs):
            real(authority)                            # another process renewed it after our early check, before we took the lock
            return real(authority, **kwargs)
        with patch.object(MachineAuthority, "renew_listener", raced):
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                certificates_cli.confirm_renewal(self.settings, "listener", plan["digest"], actor="example-operator", now=self.now)
        self.assertEqual("CERTIFICATES_PLAN_STALE", caught.exception.code)
        (record,) = self.records()
        self.assertEqual("failed", record["status"])
        self.assertNotEqual(plan["current_sha256"], self.rows()["listener"]["sha256"])      # only the other process's renewal happened

    def test_a_pin_points_to_replace(self) -> None:
        self.assertIn("certificates replace", self.refusal("pin:" + "a" * 64))

    def test_an_unknown_id_and_a_certificate_never_issued_are_refused(self) -> None:
        self.issue_everything()
        self.assertIn("certificates list", self.refusal("nonsense"))
        self.assertIn("certificates list", self.refusal("inference-client:other-host"))

    def test_the_command_line_plans_then_confirms_then_refuses_a_stale_digest(self) -> None:
        self.issue_everything()

        def run(*words: str) -> tuple[int, dict]:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                status = cli.main(["--root", str(self.root), "--json", "certificates", *words])
            return status, json.loads(out.getvalue())
        status, listed = run("list")
        self.assertEqual(0, status)
        self.assertIn("listener", {row["id"] for row in listed["certificates"]})
        status, plan = run("renew", "listener", "--plan")
        self.assertEqual(4, status)
        status, done = run("renew", "listener", "--confirm", plan["digest"], "--actor", "example-operator")
        self.assertEqual(0, status, done)
        status, refused = run("renew", "listener", "--confirm", plan["digest"], "--actor", "example-operator")
        self.assertEqual(1, status)
        self.assertEqual("CERTIFICATES_PLAN_STALE", refused["error"]["code"])


class ListenerPairIsOneUnit(World):
    """SOL-MAX H-05 R1 (F2): the listener's key and certificate are replaced as one pair; a failure or crash never leaves a pair the listener cannot load."""

    def loadable(self) -> bool:
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            context.load_cert_chain(self.state / "machine-ca" / "listener.crt", self.state / "machine-ca" / "listener.key")
        except ssl.SSLError:
            return False
        return True

    def pair(self) -> tuple[bytes, bytes]:
        return (self.state / "machine-ca" / "listener.crt").read_bytes(), (self.state / "machine-ca" / "listener.key").read_bytes()

    def test_a_failure_between_the_two_replacements_keeps_the_old_pair(self) -> None:
        import os as _os
        authority = self.issue_everything()
        before = self.pair()
        real, calls = _os.replace, []

        def flaky(source, target, *args, **kwargs):
            if str(target).endswith("listener.crt"):
                raise OSError("injected failure after the key was replaced")
            calls.append(str(target))
            return real(source, target, *args, **kwargs)
        with patch("forgecommand.machine_ca.os.replace", flaky), self.assertRaises(OSError):
            authority.renew_listener()
        self.assertIn(str(self.state / "machine-ca" / "listener.key"), calls)       # the key really was replaced first
        self.assertEqual(before, self.pair())
        self.assertTrue(self.loadable())
        self.assertEqual([], sorted(path.name for path in (self.state / "machine-ca").glob("listener.*.*")))

    def test_a_crash_mid_swap_is_undone_at_the_next_start(self) -> None:
        authority = self.issue_everything()
        root = self.state / "machine-ca"
        old_certificate, old_key = self.pair()
        authority.renew_listener()
        new_certificate, new_key = self.pair()
        self.assertNotEqual(old_key, new_key)
        # the files a crash after the key replacement leaves: new key, old certificate, old pair kept as .old, new certificate still staged
        (root / "listener.key").write_bytes(new_key)
        (root / "listener.crt").write_bytes(old_certificate)
        (root / "listener.key.old").write_bytes(old_key)
        (root / "listener.crt.old").write_bytes(old_certificate)
        (root / "listener.crt.new").write_bytes(new_certificate)
        self.assertFalse(self.loadable())
        authority.server_credentials(["worker.example.test"])              # a plain start, no force
        self.assertEqual((old_certificate, old_key), self.pair())
        self.assertTrue(self.loadable())
        self.assertEqual([], sorted(path.name for path in root.glob("listener.*.*")))

    def test_a_finished_swap_with_leftovers_keeps_the_new_pair(self) -> None:
        authority = self.issue_everything()
        root = self.state / "machine-ca"
        old = self.pair()
        authority.renew_listener()
        new = self.pair()
        (root / "listener.key.old").write_bytes(old[1])
        (root / "listener.crt.old").write_bytes(old[0])
        authority.server_credentials(["worker.example.test"])
        self.assertEqual(new, self.pair())
        self.assertEqual([], sorted(path.name for path in root.glob("listener.*.*")))

    def test_a_normal_renewal_still_works(self) -> None:
        authority = self.issue_everything()
        before = self.pair()
        authority.renew_listener()
        self.assertNotEqual(before, self.pair())
        self.assertTrue(self.loadable())
        self.assertEqual([], sorted(path.name for path in (self.state / "machine-ca").glob("listener.*.*")))


class RecordFoldersAreNeverShared(World):
    """SOL-MAX H-05 R1 (F1): each confirm has its own exclusively created audit-record folder."""

    def test_two_confirms_in_one_second_keep_two_records(self) -> None:
        import threading
        self.issue_everything()
        plan = certificates_cli.plan_renewal(self.settings, "listener", now=self.now)
        barrier = threading.Barrier(2, timeout=20)
        real = certificates_cli.plan_renewal
        first_checks = threading.local()

        def meeting(*args, **kwargs):
            result = real(*args, **kwargs)
            if not getattr(first_checks, "done", False):       # the pre-lock digest check: both threads pass it before either records
                first_checks.done = True
                barrier.wait()
            return result
        outcomes: list[object] = []

        def confirm(actor: str) -> None:
            try:
                outcomes.append(certificates_cli.confirm_renewal(self.settings, "listener", plan["digest"], actor=actor, now=self.now))
            except mc.ModelChangeRefusal as exc:
                outcomes.append(exc)
        with patch.object(certificates_cli, "plan_renewal", meeting):
            threads = [threading.Thread(target=confirm, args=(name,)) for name in ("actor-one", "actor-two")]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
        directories = sorted((Path(self.settings.runtime_dir) / "certificate-changes").iterdir())
        self.assertEqual(2, len(directories))
        records = {json.loads((d / "record.json").read_text())["status"]: json.loads((d / "record.json").read_text()) for d in directories}
        self.assertEqual({"completed", "failed"}, set(records))
        winner = next(item for item in outcomes if isinstance(item, dict))
        self.assertEqual(records["completed"]["actor"], winner and records["completed"]["actor"])
        self.assertEqual(winner["new_sha256"], records["completed"]["new_sha256"])
        self.assertIn(records["completed"]["actor"], {"actor-one", "actor-two"})
        self.assertNotEqual(records["completed"]["actor"], records["failed"]["actor"])
        self.assertEqual(str(directories[0] / "record.json") if json.loads((directories[0] / "record.json").read_text())["status"] == "completed" else str(directories[1] / "record.json"), winner["record"])

    def test_start_never_overwrites_an_existing_folder(self) -> None:
        moment = datetime(2026, 11, 11, 14, 5, 9).astimezone()
        record = certificates_cli._Record(self.settings, moment, "a" * 64, {"action": "x"})
        record.start()
        record.finish("completed")
        again = certificates_cli._Record(self.settings, moment, "a" * 64, {"action": "y"})
        again.start()          # the same second: the second record takes the _2 name, the first is untouched (FC-NOFILE N1)
        self.assertEqual(("certificate-change_2026-11-11_14-05-09", "certificate-change_2026-11-11_14-05-09_2"), (record.directory.name, again.directory.name))
        self.assertEqual("completed", json.loads(record.path.read_text())["status"])
        self.assertEqual("a" * 64, json.loads(again.path.read_text())["plan_digest"])


class Replacing(pinning.Pinning):
    def setUp(self) -> None:
        super().setUp()
        self.first = pinning.make_leaf("model-server")
        self.server = self.serve(self.first)
        status, plan = self.real_add("--fingerprint", self.first.digest, "--plan")
        self.assertEqual(4, status, plan)
        status, done = self.real_add("--fingerprint", self.first.digest, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.settings = Settings.from_root(self.root)
        self.now = datetime.now(UTC)

    def swap(self, leaf: pinning.Leaf) -> None:
        self.server.replace(self.files, leaf)

    def replace(self, identifier: str, *words: str) -> tuple[int, dict]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            status = cli.main(["--root", str(self.root), "--json", "certificates", "replace", identifier, *words])
        return status, json.loads(out.getvalue())

    def plan_for(self, *anchor: str, identifier: str | None = None) -> dict:
        status, plan = self.replace(identifier or f"pin:{self.first.digest}", *anchor, "--plan")
        self.assertEqual(4, status, plan)
        return plan

    def recorded_actor(self) -> str:
        """P11-06: a typed --actor is only a label; the recorded actor is the local principal."""
        return f"local-uid-{os.geteuid()}"

    def confirm(self, plan: dict, *anchor: str, identifier: str | None = None) -> tuple[int, dict]:
        return self.replace(identifier or f"pin:{self.first.digest}", *anchor, "--confirm", plan["digest"], "--actor", "example-operator")

    def records(self) -> list[dict]:
        return [json.loads(path.read_text()) for path in sorted((Path(self.settings.runtime_dir) / "certificate-changes").glob("*/record.json"))]

    def assert_refused(self, code: str, *anchor: str) -> None:
        before = self.config.read_bytes()
        status, result = self.replace(f"pin:{self.first.digest}", *anchor, "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(code, result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([f"{self.first.digest}.pem"], [path.name for path in self.trust_files()])

    def test_a_leaf_pin_is_planned_then_replaced_and_the_old_trust_file_is_kept(self) -> None:
        second = pinning.make_leaf("model-server", ips=(pinning.ADDRESS, "10.42.0.10"))
        self.swap(second)
        before = self.config.read_bytes()
        plan = self.plan_for("--fingerprint", second.digest)
        self.assertEqual(before, self.config.read_bytes())                                   # a plan changes nothing
        self.assertEqual([f"{self.first.digest}.pem"], [path.name for path in self.trust_files()])
        self.assertEqual(self.first.digest, plan["old_certificate"]["sha256"])
        self.assertEqual(second.digest, plan["new_certificate"]["sha256"])
        self.assertIn(f"IP:{pinning.ADDRESS}", plan["new_certificate"]["subject_alt_names"])
        self.assertRegex(plan["old_certificate"]["subject"], r"CN ?= ?model-server")  # OpenSSL 3.0 "CN = x", 3.5 "CN=x"
        (entry,) = plan["entries_rewritten"]
        self.assertEqual((pinning.ADDRESS, pinning.PORT, ["pinned-model"]), (entry["address"], entry["port"], entry["endpoints"]))
        self.assertEqual(({"pin_sha256": self.first.digest}, {"pin_sha256": second.digest}), (entry["before"], entry["after"]))
        status, done = self.confirm(plan, "--fingerprint", second.digest)
        self.assertEqual(0, status, done)
        self.assertEqual([{"address": pinning.ADDRESS, "port": pinning.PORT, "mode": "pinned", "pin_sha256": second.digest}], self.body()["inference_network_policy"]["tls"])
        self.assertEqual(sorted([f"{self.first.digest}.pem", f"{second.digest}.pem"]), [path.name for path in self.trust_files()])
        self.assertEqual(self.first.pem.decode().strip(), (self.state / "inference-trust" / f"{self.first.digest}.pem").read_text().strip())
        reloaded = Settings.from_root(self.root)
        assert reloaded.inference_network_policy is not None
        with checked_opener(reloaded.inference_network_policy.bound_to(self.state)).open(pinning.URL + "/models", timeout=5) as response:
            self.assertEqual(200, response.status)
        self.assertTrue(Path(done["backup"]).is_file())
        (record,) = self.records()
        self.assertEqual(("certificates replace", "completed", self.recorded_actor(), self.first.digest, second.digest),
                         (record["action"], record["status"], record["actor"], record["old_sha256"], record["new_sha256"]))

    def test_an_authority_pin_is_replaced_by_another_authority(self) -> None:
        self.write(BASE_CONFIG)                                                              # start again with an authority pin
        for path in (self.state / "inference-trust").glob("*.pem"):
            path.unlink()
        authority = pinning.make_authority("First Authority")
        self.swap(pinning.make_leaf("model-server", authority=authority))
        given = self.pem_file(authority, "first-authority.pem")
        status, plan = self.real_add("--ca-pem", given, "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(0, self.real_add("--ca-pem", given, "--confirm", plan["digest"])[0])
        other = pinning.make_authority("Second Authority")
        self.swap(pinning.make_leaf("model-server", authority=other))
        new_file = self.pem_file(other, "second-authority.pem")
        shown = self.plan_for("--ca-pem", new_file, identifier=f"pin:{authority.digest}")
        self.assertEqual({"ca_pem_sha256": other.digest}, shown["entries_rewritten"][0]["after"])
        status, done = self.confirm(shown, "--ca-pem", new_file, identifier=f"pin:{authority.digest}")
        self.assertEqual(0, status, done)
        (entry,) = self.body()["inference_network_policy"]["tls"]
        self.assertEqual(other.digest, entry["ca_pem_sha256"])
        self.assertNotIn("pin_sha256", entry)
        self.assertEqual(sorted([f"{authority.digest}.pem", f"{other.digest}.pem"]), [path.name for path in self.trust_files()])

    def test_a_wrong_digest_is_refused_and_nothing_changes(self) -> None:
        second = pinning.make_leaf("model-server")
        self.swap(second)
        before = self.config.read_bytes()
        status, result = self.replace(f"pin:{self.first.digest}", "--fingerprint", second.digest, "--confirm", "0" * 64, "--actor", "example-operator")
        self.assertEqual(1, status)
        self.assertEqual("CERTIFICATES_PLAN_STALE", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual(1, len(self.trust_files()))
        self.assertEqual([], self.records())

    def test_a_new_certificate_without_the_address_in_its_names_is_refused(self) -> None:
        second = pinning.make_leaf("model-server", ips=("10.42.0.10",))
        self.swap(second)
        self.assert_refused("SETUP_ENDPOINT_PIN_SAN", "--fingerprint", second.digest)

    def test_an_expired_new_certificate_is_refused(self) -> None:
        second = pinning.make_leaf("model-server", expired=True)
        self.swap(second)
        self.assert_refused("SETUP_ENDPOINT_PIN_EXPIRED", "--fingerprint", second.digest)

    def test_only_a_pin_can_be_replaced_and_an_unknown_pin_is_refused(self) -> None:
        status, result = self.replace("listener", "--discover", "--accept-first-use", "--plan")
        self.assertEqual(("CERTIFICATES_NOT_A_PIN", True), (result["error"]["code"], "certificates renew listener" in json.dumps(result)), result)
        status, result = self.replace("pin:" + "a" * 64, "--discover", "--accept-first-use", "--plan")
        self.assertEqual("CERTIFICATES_UNKNOWN", result["error"]["code"])
        status, result = self.replace(f"pin:{self.first.digest}", "--plan")
        self.assertEqual("CERTIFICATES_ANCHOR", result["error"]["code"])

    def test_a_failure_while_the_file_is_rewritten_puts_the_configuration_back(self) -> None:
        second = pinning.make_leaf("model-server")
        self.swap(second)
        plan = self.plan_for("--fingerprint", second.digest)
        before = self.config.read_bytes()
        real = mc.replace_config
        calls: list[int] = []

        def broken_once(path, data, status):
            real(path, data, status)
            calls.append(1)
            if len(calls) == 1:
                raise OSError("disk trouble after the write")
        with patch.object(mc, "replace_config", broken_once):
            status, result = self.confirm(plan, "--fingerprint", second.digest)
        self.assertEqual(1, status, result)
        self.assertEqual("CERTIFICATES_REPLACE_FAILED", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([f"{self.first.digest}.pem"], [path.name for path in self.trust_files()])
        (record,) = self.records()
        self.assertEqual("failed", record["status"])

    def test_the_record_is_pending_while_the_pin_is_installed_and_completed_after(self) -> None:
        second = pinning.make_leaf("model-server")
        self.swap(second)
        plan = self.plan_for("--fingerprint", second.digest)
        seen: list[list[dict]] = []
        real = setup_endpoint.install_pin

        def watching(settings, planned):
            seen.append(self.records())
            return real(settings, planned)
        with patch.object(setup_endpoint, "install_pin", watching):
            status, done = self.confirm(plan, "--fingerprint", second.digest)
        self.assertEqual(0, status, done)
        self.assertEqual(["pending"], [item["status"] for item in seen[0]])
        self.assertEqual(["completed"], [item["status"] for item in self.records()])

    def test_the_digest_is_checked_again_once_the_lock_is_held(self) -> None:
        first_shown = pinning.make_leaf("model-server")
        self.swap(first_shown)
        plan = self.plan_for("--discover", "--accept-first-use")
        real = MachineAuthority.exclusive
        swapped = pinning.make_leaf("model-server")

        def raced(authority: MachineAuthority):
            self.swap(swapped)                         # the server shows another certificate after the early check, before the lock is held
            return real(authority)
        before = self.config.read_bytes()
        with patch.object(MachineAuthority, "exclusive", raced):
            status, result = self.confirm(plan, "--discover", "--accept-first-use")
        self.assertEqual(1, status, result)
        self.assertEqual("CERTIFICATES_PLAN_STALE", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual(1, len(self.trust_files()))
        self.assertEqual(["failed"], [item["status"] for item in self.records()])



if __name__ == "__main__":
    unittest.main()


def cluster_certificate(*, lived: int, left: float, address: str = "10.42.0.9") -> tuple[str, str]:
    """A self-signed leaf for a cluster's model server that began ``lived`` days ago and ends in ``left`` days; returns (pem, sha256 of the der)."""
    import hashlib
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example model")])
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=lived)).not_valid_after(now + timedelta(days=left)).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))]), critical=False).sign(key, hashes.SHA256()))
    return certificate.public_bytes(serialization.Encoding.PEM).decode(), hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()


class ClusterWorld(World):
    def setUp(self) -> None:
        from tests.test_controller_lock_health import make_root
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = make_root(Path(self.directory.name))
        self.state = Path(Settings.from_root(self.root).database).parent
        self.now = datetime.now(UTC)

    def add_cluster(self, cluster_id: str, *, tls: dict | None, address: str = "10.42.0.9") -> None:
        from forgecommand.database import Database
        from forgecommand.kube_cluster import ClusterStore
        from forgecommand.kube_config import parse_config
        from tests.test_kube_config import tls_body
        database = Database(Path(self.settings.database))
        database.migrate()
        value = tls_body(tls=tls, address=address, port=8443, insecure_network=tls is None)
        if tls is None:
            del value["model_endpoints"][0]["tls"]
        ClusterStore(database).add(cluster_id, parse_config(value), actor="admin", reason="test")

    def pinned(self, cluster_id: str, *, lived: int = 30, left: float = 300) -> str:
        pem, digest = cluster_certificate(lived=lived, left=left)
        self.add_cluster(cluster_id, tls={"pin_sha256": digest, "certificate_pem": pem})
        return digest

    def doctor_item(self) -> dict:
        from forgecommand import doctor
        return next(item for item in doctor.run_doctor_read_only(self.root)["checks"] if item["check_id"] == "inference.cluster_network")


class ClusterPinsListed(ClusterWorld):
    def test_a_healthy_pin_is_listed_with_its_cluster_version_and_endpoint_and_needs_no_attention(self) -> None:
        digest = self.pinned("example-cluster")
        listed = certificates_cli.list_certificates(self.settings, now=self.now)
        row = next(item for item in listed["certificates"] if item["id"].startswith("cluster-pin:"))
        self.assertEqual(f"cluster-pin:example-cluster:v1:{digest}", row["id"])
        self.assertEqual("OK", row["state"])
        self.assertIn("example-cluster", row["what"])
        self.assertIn("version 1", row["what"])
        self.assertTrue(any("10.42.0.9:8443" in used for used in row["used_by"]))
        self.assertNotIn(row["id"], listed["needs_attention"])
        self.assertFalse(any(item["id"].startswith("pin:") and digest in item["id"] for item in listed["certificates"]))

    def test_a_pin_near_its_end_or_past_it_says_so_and_names_the_remediation_and_needs_attention(self) -> None:
        digest = self.pinned("example-cluster", lived=30, left=300)
        for days, state in ((250, "RENEW SOON"), (400, "EXPIRED")):
            listed = certificates_cli.list_certificates(self.settings, now=self.now + timedelta(days=days))
            row = next(item for item in listed["certificates"] if item["id"].startswith("cluster-pin:"))
            self.assertEqual(state, row["state"])
            self.assertIn(row["id"], listed["needs_attention"])
            self.assertIn("new configuration version", row["note"])
            self.assertIn("forgecommand cluster check --cluster-id example-cluster", row["note"])
            self.assertFalse(any(row["id"] in step for step in listed["next"]))
        self.assertIn(digest, row["id"])

    def test_an_expired_cluster_pin_gets_its_fix_line_once_per_cluster(self) -> None:
        self.pinned("example-cluster", lived=30, left=300)
        listed = certificates_cli.list_certificates(self.settings, now=self.now + timedelta(days=400))
        fixes = [step for step in listed["next"] if "forgecommand cluster check --cluster-id example-cluster" in step]
        self.assertEqual(1, len(fixes))
        self.assertTrue(fixes[0].startswith("Pin the server's new certificate"))
        self.assertIn("certificates cluster-pin example-cluster", fixes[0])

    def test_renew_and_replace_refuse_a_cluster_pin_in_words_that_point_to_the_new_version(self) -> None:
        digest = self.pinned("example-cluster")
        identifier = f"cluster-pin:example-cluster:v1:{digest}"
        with self.assertRaises(mc.ModelChangeRefusal) as renew:
            certificates_cli.plan_renewal(self.settings, identifier, now=self.now)
        with self.assertRaises(mc.ModelChangeRefusal) as replace:
            certificates_cli.plan_replacement(self.settings, identifier, None, now=self.now)
        for caught in (renew, replace):
            self.assertIn("new configuration version", str(caught.exception))
            self.assertIn("forgecommand cluster check --cluster-id example-cluster", str(caught.exception))

    def test_cluster_fix_never_puts_an_unchecked_id_or_a_placeholder_in_a_command(self) -> None:
        for bad in ("x; rm", None, "", "UP"):
            self.assertNotIn("--cluster-id", certificates_cli.cluster_fix(bad))
        self.assertIn("new configuration version", certificates_cli.cluster_fix("x; rm"))

    def test_listing_with_no_cluster_or_no_database_adds_no_cluster_row(self) -> None:
        listed = certificates_cli.list_certificates(self.settings, now=self.now)
        self.assertFalse(any(item["id"].startswith("cluster-pin:") for item in listed["certificates"]))


class ClusterPinCommand(ClusterWorld):
    """``certificates cluster-pin``: plan, then confirm creates the next configuration version through ``cluster_change``."""

    def setUp(self) -> None:
        super().setUp()
        self.files = Path(self.directory.name)

    def pem_file(self, name: str, pem: str) -> str:
        path = self.files / name
        path.write_text(pem, encoding="ascii")
        return str(path)

    def controller(self) -> object:
        _, Controller, *_ = cli._runtime_components()
        return Controller.from_root(self.root)

    def request(self, path: str, kind: str = "pem") -> setup_endpoint.PinRequest:
        return setup_endpoint.PinRequest(kind, path)

    def go(self, cluster: str, endpoint: str, request, **options) -> dict:
        plan = certificates_cli.plan_cluster_pin(self.settings, cluster, endpoint, request, now=self.now)
        return certificates_cli.confirm_cluster_pin(self.settings, cluster, endpoint, request, plan["digest"], actor="admin", reason="rotate", controller=self.controller(), now=self.now)

    def stored(self, cluster: str):
        from forgecommand.database import Database
        from forgecommand.kube_cluster import ClusterStore
        return ClusterStore(Database(Path(self.settings.database))).current(cluster)

    def test_plan_then_confirm_creates_the_next_version_with_the_tls_entry_and_names_the_next_step(self) -> None:
        self.add_cluster("example-cluster", tls=None)
        pem, digest = cluster_certificate(lived=1, left=300)
        request = self.request(self.pem_file("model-server-1.pem", pem))
        plan = certificates_cli.plan_cluster_pin(self.settings, "example-cluster", "10.42.0.9:8443", request, now=self.now)
        self.assertEqual(1, plan["current_version"])
        self.assertIsNone(plan["old_digest"])
        self.assertEqual(digest, plan["new_digest"])
        self.assertTrue(plan["insecure_network_becomes_false"])
        self.assertRegex(plan["digest"], r"^[0-9a-f]{64}$")
        self.assertIn("cluster check", plan["reminder"])
        self.assertEqual(1, self.stored("example-cluster").version)          # a plan changes nothing
        done = certificates_cli.confirm_cluster_pin(self.settings, "example-cluster", "10.42.0.9:8443", request, plan["digest"], actor="admin", reason="pin it", controller=self.controller(), now=self.now)
        self.assertEqual(2, done["version"])
        self.assertEqual(["forgecommand cluster check --cluster-id example-cluster"], done["next"])
        stored = self.stored("example-cluster")
        self.assertEqual(2, stored.version)
        self.assertEqual(digest, stored.config.endpoints[0].tls["pin_sha256"])
        self.assertFalse(stored.config.insecure_network)

    def test_rotating_an_existing_pin_replaces_the_digest(self) -> None:
        old = self.pinned("example-cluster")
        pem, digest = cluster_certificate(lived=1, left=300)
        plan = certificates_cli.plan_cluster_pin(self.settings, "example-cluster", "10.42.0.9:8443", self.request(self.pem_file("new.pem", pem)), now=self.now)
        self.assertEqual(old, plan["old_digest"])
        self.assertFalse(plan["insecure_network_becomes_false"])
        self.go("example-cluster", "10.42.0.9:8443", self.request(self.pem_file("new2.pem", pem)))
        self.assertEqual(digest, self.stored("example-cluster").config.endpoints[0].tls["pin_sha256"])
        with self.assertRaises(mc.ModelChangeRefusal) as same:          # the same certificate again is not a change
            certificates_cli.plan_cluster_pin(self.settings, "example-cluster", "10.42.0.9:8443", self.request(self.pem_file("new3.pem", pem)), now=self.now)
        self.assertIn("already trusts", str(same.exception))

    def test_a_plan_is_refused_once_another_version_has_landed(self) -> None:
        self.add_cluster("example-cluster", tls=None)
        pem, _ = cluster_certificate(lived=1, left=300)
        request = self.request(self.pem_file("a.pem", pem))
        plan = certificates_cli.plan_cluster_pin(self.settings, "example-cluster", "10.42.0.9:8443", request, now=self.now)
        other, _ = cluster_certificate(lived=1, left=200)
        self.go("example-cluster", "10.42.0.9:8443", self.request(self.pem_file("b.pem", other)))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            certificates_cli.confirm_cluster_pin(self.settings, "example-cluster", "10.42.0.9:8443", request, plan["digest"], actor="admin", reason="late", controller=self.controller(), now=self.now)
        self.assertIn("PLAN_STALE", caught.exception.code)
        self.assertEqual(2, self.stored("example-cluster").version)

    def test_refusals_are_plain_and_change_nothing(self) -> None:
        self.add_cluster("example-cluster", tls=None)
        pem, _ = cluster_certificate(lived=1, left=300)
        good = self.request(self.pem_file("a.pem", pem))
        cases = (("no-such-cluster", "10.42.0.9:8443", good, "No cluster"), ("example-cluster", "10.42.0.77:8443", good, "no model endpoint at 10.42.0.77:8443"),
                 ("example-cluster", "10.42.0.9:8443", self.request(str(self.files / "missing.pem")), "exactly one certificate"), ("example-cluster", "10.42.0.9:8443", None, "exactly one of"),
                 ("example-cluster", "10.42.0.9", good, "ADDRESS:PORT"))
        for cluster, endpoint, request, words in cases:
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                certificates_cli.plan_cluster_pin(self.settings, cluster, endpoint, request, now=self.now)
            self.assertIn(words, str(caught.exception))
            self.assertIn("Nothing was changed", str(caught.exception))
            self.assertIn("Next:", str(caught.exception))
        with self.assertRaises(mc.ModelChangeRefusal) as both:
            setup_endpoint.pin_request(None, "a.pem", "b.pem", False, False)
        self.assertIn("More than one", str(both.exception))
        self.assertEqual(1, self.stored("example-cluster").version)

    def test_ca_pem_anchors_an_authority_with_ca_pem_sha256(self) -> None:
        self.add_cluster("example-cluster", tls=None)
        pem, digest = cluster_certificate(lived=1, left=300)
        plan = certificates_cli.plan_cluster_pin(self.settings, "example-cluster", "10.42.0.9:8443", self.request(self.pem_file("ca.pem", pem), "ca-pem"), now=self.now)
        self.assertIn("authority", plan["trusts"])
        self.go("example-cluster", "10.42.0.9:8443", self.request(self.pem_file("ca2.pem", pem), "ca-pem"))
        tls = self.stored("example-cluster").config.endpoints[0].tls
        self.assertEqual(digest, tls["ca_pem_sha256"])
        self.assertNotIn("pin_sha256", tls)

    def test_insecure_network_flips_only_when_every_endpoint_has_tls(self) -> None:
        from forgecommand.database import Database
        from forgecommand.kube_cluster import ClusterStore
        from forgecommand.kube_config import parse_config
        from tests.test_kube_config import tls_body
        pem, digest = cluster_certificate(lived=1, left=300)
        value = tls_body(tls=None, address="10.42.0.9", port=8443, insecure_network=True)
        del value["model_endpoints"][0]["tls"]
        second = {**value["model_endpoints"][0], "name": "model-server-2", "address": "10.42.0.10"}
        value["model_endpoints"].append(second)
        database = Database(Path(self.settings.database))
        database.migrate()
        ClusterStore(database).add("example-cluster", parse_config(value), actor="admin", reason="test")
        first = certificates_cli.plan_cluster_pin(self.settings, "example-cluster", "10.42.0.9:8443", self.request(self.pem_file("a.pem", pem)), now=self.now)
        self.assertFalse(first["insecure_network_becomes_false"])
        self.go("example-cluster", "10.42.0.9:8443", self.request(self.pem_file("a2.pem", pem)))
        self.assertTrue(self.stored("example-cluster").config.insecure_network)
        other, _ = cluster_certificate(lived=1, left=300, address="10.42.0.10")
        last = certificates_cli.plan_cluster_pin(self.settings, "example-cluster", "10.42.0.10:8443", self.request(self.pem_file("b.pem", other)), now=self.now)
        self.assertTrue(last["insecure_network_becomes_false"])
        self.go("example-cluster", "10.42.0.10:8443", self.request(self.pem_file("b2.pem", other)))
        self.assertFalse(self.stored("example-cluster").config.insecure_network)

    def test_the_command_line_plans_with_exit_4_and_confirm_needs_actor_and_reason(self) -> None:
        self.add_cluster("example-cluster", tls=None)
        pem, _ = cluster_certificate(lived=1, left=300)
        path = self.pem_file("a.pem", pem)
        argv = ["certificates", "cluster-pin", "example-cluster", "--endpoint", "10.42.0.9:8443", "--pem", path]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), *argv, "--plan"])
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code, err.getvalue())
        digest = json.loads(out.getvalue())["digest"]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.EXIT_REFUSED, cli.main(["--root", str(self.root), *argv, "--confirm", digest, "--actor", "admin"]))
        self.assertEqual(1, self.stored("example-cluster").version)


class ClusterNetworkDoctor(ClusterWorld):
    def test_a_plain_cluster_is_degraded_naming_its_endpoints_and_both_fixes(self) -> None:
        self.add_cluster("example-cluster", tls=None)
        item = self.doctor_item()
        self.assertEqual("DEGRADED", item["status"])
        self.assertIn("example-cluster", item["reason"])
        self.assertIn("example-model (10.42.0.9:8443)", item["reason"])
        self.assertIn("unencrypted", item["reason"])
        self.assertIn("unauthenticated", item["reason"])
        for words in ("forgecommand certificates cluster-pin", "--endpoint ADDRESS:PORT", "insecure_network becomes false", "forgecommand cluster check"):
            self.assertIn(words, item["remediation"])
        self.assertNotIn("certificate_pem", item["remediation"])

    def test_an_all_https_cluster_with_a_healthy_pin_and_no_cluster_at_all_are_healthy(self) -> None:
        from forgecommand.database import Database
        Database(Path(self.settings.database)).migrate()
        first = self.doctor_item()
        self.assertEqual("HEALTHY", first["status"], first)
        self.pinned("example-cluster")
        self.assertEqual("HEALTHY", self.doctor_item()["status"])

    def test_a_pin_near_its_end_is_degraded_naming_cluster_version_digest_and_remediation(self) -> None:
        digest = self.pinned("example-cluster", lived=300, left=10)
        item = self.doctor_item()
        self.assertEqual("DEGRADED", item["status"])
        self.assertIn("example-cluster", item["reason"])
        self.assertIn("version 1", item["reason"])
        self.assertIn(digest[:16], item["reason"])
        self.assertIn("RENEW SOON", item["reason"])
        self.assertIn("new configuration version", item["remediation"])
        self.assertIn("forgecommand cluster check --cluster-id example-cluster", item["remediation"])

    def test_an_expired_pin_is_degraded(self) -> None:
        self.pinned("example-cluster", lived=300, left=-1)
        item = self.doctor_item()
        self.assertEqual("DEGRADED", item["status"])
        self.assertIn("EXPIRED", item["reason"])

    def test_the_doctor_check_writes_nothing(self) -> None:
        self.pinned("example-cluster")
        before = snapshot(self.state)
        self.doctor_item()
        after = snapshot(self.state)
        self.assertEqual({k: v for k, v in before.items() if not k.endswith(("-wal", "-shm"))}, {k: v for k, v in after.items() if not k.endswith(("-wal", "-shm"))})
