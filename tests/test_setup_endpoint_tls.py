"""ECO-D-071: ``setup endpoint tls`` moves an endpoint to its model host's secure front (machine mode) and sets or clears explicit client certificate paths.

A temporary controller root; no network (the model list is a fake that checks it was given the bound policy and the grant seam), no live controller.  The controller database and the machine
authority's front record are written by hand in the shape the product writes them (as tests/test_inference_end_to_end_tls.py does)."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.serialization import Encoding

from forgecommand import inference_policy, setup_endpoint_tls
from forgecommand import model_change as mc
from forgecommand.config import Settings
from forgecommand.database import make_private_folders
from forgecommand.inference_policy import InferenceNetworkPolicy

from tests.test_inference_tls import Authority
from tests.test_setup_endpoint import LAN, STATEMENT, World

MACHINE = "example-machine"
FRONT = "10.42.0.9"
PORT = 8443
GRANT = "grant-1"
ENDPOINT = "model-server-1"


class TlsWorld(World):
    def setUp(self) -> None:
        super().setUp()
        self.lan(ENDPOINT)
        self.state = Path(Settings.from_root(self.root).database).parent
        self.fetched: list[tuple[str, bool]] = []
        self.models = ("example-model",)
        self.enroll()
        self.grant()
        self.front()

    # ---- what the controller holds
    def database(self) -> sqlite3.Connection:
        path = self.state / "controller.sqlite3"
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE IF NOT EXISTS machine_identities (machine_id TEXT PRIMARY KEY, state TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS machine_telemetry_grants (grant_id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, "
                           "granted_at TEXT NOT NULL, expires_at TEXT NOT NULL, ended_at TEXT)")
        return connection

    def enroll(self, machine: str = MACHINE, state: str = "APPROVED") -> None:
        make_private_folders(self.state)      # (0700 like the product, so a umask of 0002 does not make the CLI refuse it)
        with self.database() as connection:
            connection.execute("INSERT OR REPLACE INTO machine_identities VALUES(?,?)", (machine, state))

    def grant(self, endpoint: str = ENDPOINT, machine: str = MACHINE, *, days: int = 30) -> None:
        stamp = lambda moment: moment.astimezone(datetime.timezone.utc).isoformat(timespec="seconds")  # noqa: E731
        now = datetime.datetime.now(datetime.timezone.utc)
        with self.database() as connection:
            connection.execute("DELETE FROM machine_telemetry_grants")
            connection.execute("INSERT INTO machine_telemetry_grants VALUES(?,?,?,?,?,NULL)", (GRANT, machine, endpoint, stamp(now - datetime.timedelta(days=1)), stamp(now + datetime.timedelta(days=days))))

    def front(self, machine: str = MACHINE, *, grant_id: str = GRANT, address: str = FRONT, port: int = PORT) -> None:
        path = self.state / "machine-ca" / "inference-fronts" / f"{machine}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        kept = {"sha256": "1" * 64, "serial": "01", "public_key_sha256": "0" * 64, "not_after": "2030-01-01T00:00:00Z", "certificate_pem": "x"}
        path.write_text(json.dumps({"grant_id": grant_id, "address": address, "port": port, "certificates": [kept]}))
        path.chmod(0o600)

    # ---- the verb
    def seams(self) -> mc.Seams:
        def fetch(url: str, timeout: float, limit: int, **kwargs: object) -> bytes:
            policy = kwargs.get("policy")
            bound = isinstance(policy, InferenceNetworkPolicy) and policy.state_root == self.state and policy.grant_check is not None
            if url.startswith("https://") and bound:
                host, port = urlsplit(url).hostname, urlsplit(url).port
                self.assertIsNotNone(policy.tls_entry(str(host), port))           # type: ignore[union-attr]
                self.assertEqual(GRANT, policy.grant_check(MACHINE, str(host), int(port or 0)))       # type: ignore[union-attr, misc]  # the grant seam sees the staged URL
            self.fetched.append((url, bound))
            return json.dumps({"data": [{"id": name} for name in self.models]}).encode()
        return mc.Seams(fetch=fetch)

    def tls(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "tls", *words, fake=self.seams())

    def move(self, *extra: str) -> tuple[int, dict]:
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, *extra, "--plan")
        self.assertEqual(4, status, plan)
        return self.tls(ENDPOINT, "--machine", MACHINE, *extra, "--confirm", plan["digest"])

    def refusal(self, code: str, *words: str) -> dict:
        before = self.config.read_bytes()
        status, result = self.tls(*words)
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        for word in ("Nothing was changed.", "Next:"):
            self.assertIn(word, result["error"]["message"])
        self.assertEqual(before, self.config.read_bytes())
        return result

    def entries(self) -> list[dict]:
        return self.body()["inference_network_policy"].get("tls", [])

    def url(self, endpoint: str = ENDPOINT) -> str:
        return next(item["url"] for item in self.body()["inference_endpoints"]["endpoints"] if item["endpoint_id"] == endpoint)

    def files(self) -> tuple[str, str]:
        certificate, key = self.root / "client.crt", self.root / "client.key"
        certificate.write_text("x")
        key.write_text("y")
        certificate.chmod(0o644)
        key.chmod(0o600)
        return str(certificate), str(key)


class Moves(TlsWorld):
    def test_plan_then_confirm_moves_the_endpoint_and_swaps_the_targets(self) -> None:
        before = self.config.read_bytes()
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--reason", "front", "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(before, self.config.read_bytes(), "a plan changes nothing")
        self.assertEqual(f"http://{LAN}:8000/v1", plan["url_before"])
        self.assertEqual(f"https://{FRONT}:{PORT}/v1", plan["url_after"])
        self.assertEqual({"address": FRONT, "port": PORT, "mode": "machine", "machine_id": MACHINE}, plan["changes"]["inference_network_policy.tls"]["added_or_replaced"])
        self.assertEqual(FRONT, plan["changes"]["inference_network_policy.private_targets"]["added"])
        self.assertEqual([f"private target {LAN}"], plan["changes"]["inference_network_policy.private_targets"]["removed"])
        self.assertTrue(any(bound for url, bound in self.fetched if url.startswith("https://")), "the live check ran through the bound policy")
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--reason", "front", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("ENDPOINT_TLS_CHANGED", done["status"])
        self.assertEqual(f"https://{FRONT}:{PORT}/v1", self.url())
        self.assertEqual([{"address": FRONT, "port": PORT, "mode": "machine", "machine_id": MACHINE}], self.entries())
        self.assertEqual([FRONT], self.body()["inference_network_policy"]["private_targets"])
        self.assertEqual(before, Path(done["backup"]).read_bytes())
        record = json.loads(Path(done["record"]).read_text())
        self.assertEqual("setup endpoint tls", record["action"])
        self.assertEqual("front", record["inputs"]["reason"])
        self.assertEqual(f"https://{FRONT}:{PORT}/v1", Settings.from_root(self.root).endpoint(ENDPOINT).url)

    def test_the_old_address_is_kept_while_another_endpoint_uses_it(self) -> None:
        status, result = self.plan_then_confirm("second", f"http://{LAN}:9000/v1", "--private-target", LAN, "--plain-http-statement", STATEMENT)
        self.assertEqual(0, status, result)
        status, done = self.move()
        self.assertEqual(0, status, done)
        self.assertEqual([LAN, FRONT], self.body()["inference_network_policy"]["private_targets"])
        self.assertEqual(f"http://{LAN}:9000/v1", self.url("second"))

    def _shared_world(self, entry: dict) -> None:
        body = self.body()
        body["inference_network_policy"]["tls"] = [entry]
        body["inference_network_policy"]["private_targets"].append(FRONT)
        pool = body["inference_endpoints"]["endpoints"]
        pool.append({**pool[0], "endpoint_id": "second", "url": f"https://{FRONT}:{PORT}/v1"})
        self.write(body)

    def test_a_pinned_entry_another_endpoint_uses_at_the_new_address_is_not_replaced(self) -> None:
        self._shared_world({"address": FRONT, "port": PORT, "mode": "pinned", "pin_sha256": "a" * 64})
        result = self.refusal("SHARED_ENTRY", ENDPOINT, "--machine", MACHINE, "--plan")
        self.assertIn("'second'", result["error"]["message"])

    def test_a_machine_entry_for_another_machine_another_endpoint_uses_is_not_replaced(self) -> None:
        self._shared_world({"address": FRONT, "port": PORT, "mode": "machine", "machine_id": "other-machine"})
        self.refusal("SHARED_ENTRY", ENDPOINT, "--machine", MACHINE, "--plan")

    def test_an_old_pinned_entry_is_removed_when_unshared_and_kept_when_shared(self) -> None:
        pin_host = "192.168.60.5"
        body = self.body()
        body["inference_network_policy"]["private_targets"].append(pin_host)
        body["inference_network_policy"]["tls"] = [{"address": pin_host, "port": 8443, "mode": "pinned", "pin_sha256": "a" * 64}]
        pool = body["inference_endpoints"]["endpoints"]
        pool[0]["url"] = f"https://{pin_host}:8443/v1"
        pool.append({**pool[0], "endpoint_id": "second"})
        self.write(body)
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual([], plan["changes"]["inference_network_policy.tls"]["removed"])
        self.assertTrue(any("kept" in note for note in plan["notes"]), plan["notes"])
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual({pin_host, FRONT}, {item["address"] for item in self.entries()})
        body = self.body()
        body["inference_endpoints"]["endpoints"] = [item for item in body["inference_endpoints"]["endpoints"] if item["endpoint_id"] != "second"]
        body["inference_endpoints"]["endpoints"][0]["url"] = f"https://{pin_host}:8443/v1"
        body["inference_network_policy"]["tls"] = [item for item in body["inference_network_policy"]["tls"] if item["address"] == pin_host]
        self.write(body)
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual([f"tls entry {pin_host}:8443"], plan["changes"]["inference_network_policy.tls"]["removed"])
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual([FRONT], [item["address"] for item in self.entries()])
        self.assertNotIn(pin_host, self.body()["inference_network_policy"]["private_targets"])

    def test_a_stale_digest_is_refused(self) -> None:
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--plan")
        self.assertEqual(4, status, plan)
        self.front(port=9443)                                  # the recorded front moved after the plan
        before = self.config.read_bytes()
        status, result = self.tls(ENDPOINT, "--machine", MACHINE, "--confirm", plan["digest"])
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_CHANGED", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())

    def test_unchanged_is_refused(self) -> None:
        status, _done = self.move()
        self.assertEqual(0, status)
        self.refusal("UNCHANGED", ENDPOINT, "--machine", MACHINE, "--plan")


class Refusals(TlsWorld):
    def test_machine_not_enrolled(self) -> None:
        self.refusal("NOT_ENROLLED", ENDPOINT, "--machine", "other-machine", "--plan")

    def test_machine_revoked(self) -> None:
        self.enroll(state="REVOKED")
        self.refusal("NOT_ENROLLED", ENDPOINT, "--machine", MACHINE, "--plan")

    def test_no_grant(self) -> None:
        with self.database() as connection:
            connection.execute("DELETE FROM machine_telemetry_grants")
        self.refusal("NO_GRANT", ENDPOINT, "--machine", MACHINE, "--plan")

    def test_expired_grant(self) -> None:
        self.grant(days=-1)
        self.refusal("NO_GRANT", ENDPOINT, "--machine", MACHINE, "--plan")

    def test_grant_for_another_endpoint(self) -> None:
        self.grant("another-endpoint")
        self.refusal("GRANT_OTHER", ENDPOINT, "--machine", MACHINE, "--plan")

    def test_front_record_missing(self) -> None:
        (self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json").unlink()
        result = self.refusal("FRONT_MISSING", ENDPOINT, "--machine", MACHINE, "--plan")
        self.assertIn("--front ADDRESS:PORT", result["error"]["message"])
        self.assertNotIn("so it fetches", result["error"]["message"])

    def _record(self) -> Path:
        return self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json"

    def _untrusted(self) -> None:
        result = self.refusal("FRONT_RECORD_UNREADABLE", ENDPOINT, "--machine", MACHINE, "--front", f"10.42.0.10:{PORT}", "--plan")
        self.assertIn(f"{MACHINE}.json", result["error"]["message"])
        self.assertEqual([], self.fetched)

    def test_a_corrupt_front_record_is_not_treated_as_no_record(self) -> None:
        self._record().write_text("{not json")
        self._untrusted()

    def test_a_malformed_front_record_is_not_treated_as_no_record(self) -> None:
        self._record().write_text(json.dumps({"grant_id": GRANT, "address": "not-an-ip", "port": PORT, "certificates": []}))
        self._untrusted()

    def test_an_unreadable_front_record_is_not_treated_as_no_record(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root reads mode 000 files")
        self._record().chmod(0)
        self._untrusted()

    def test_a_linked_front_record_is_not_treated_as_no_record(self) -> None:
        real = self._record().with_name("real.txt")
        self._record().rename(real)
        self._record().symlink_to(real)
        self._untrusted()

    def test_front_record_for_another_grant(self) -> None:
        self.front(grant_id="grant-0")
        result = self.refusal("FRONT_GRANT", ENDPOINT, "--machine", MACHINE, "--plan")
        self.assertIn("--front ADDRESS:PORT", result["error"]["message"])

    def test_first_time_front_with_no_record_plans_and_confirms_without_contacting_the_network(self) -> None:
        (self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json").unlink()
        before = self.config.read_bytes()
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"10.42.0.10:{PORT}", "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.fetched, "no network contact: the front has no certificate yet")
        self.assertEqual(f"https://10.42.0.10:{PORT}/v1", plan["url_after"])
        text = json.dumps(plan["checked"] + plan["notes"] + plan["next"])
        for word in ("NOT checked", "unreachable", "fails closed", "next report", "doctor"):
            self.assertIn(word, text)
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"10.42.0.10:{PORT}", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual([], self.fetched)
        self.assertEqual(f"https://10.42.0.10:{PORT}/v1", self.url())
        self.assertEqual([{"address": "10.42.0.10", "port": PORT, "mode": "machine", "machine_id": MACHINE}], self.entries())
        self.assertIn("--front 10.42.0.10:8443", json.dumps(plan["next"]))

    def test_first_time_front_for_an_earlier_grant_and_digest_binds_the_front(self) -> None:
        self.front(grant_id="grant-0")
        status, one = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"10.42.0.10:{PORT}", "--plan")
        self.assertEqual(4, status, one)
        _status, other = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"10.42.0.11:{PORT}", "--plan")
        self.assertNotEqual(one["digest"], other["digest"])
        status, wrong = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"10.42.0.11:{PORT}", "--confirm", one["digest"])
        self.assertEqual(1, status, wrong)
        self.assertEqual("SETUP_ENDPOINT_CHANGED", wrong["error"]["code"])

    def test_front_equal_to_the_record_is_accepted_and_still_checked_live(self) -> None:
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"{FRONT}:{PORT}", "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(any(url.startswith("https://") for url, _bound in self.fetched))

    def test_front_that_differs_from_the_record_is_refused_naming_the_record(self) -> None:
        result = self.refusal("FRONT_MISMATCH", ENDPOINT, "--machine", MACHINE, "--front", f"10.42.0.10:{PORT}", "--plan")
        self.assertIn(f"{FRONT}:{PORT}", result["error"]["message"])
        self.refusal("FRONT_MISMATCH", ENDPOINT, "--machine", MACHINE, "--front", f"{FRONT}:{PORT + 1}", "--plan")

    def test_bad_front_forms_are_refused(self) -> None:
        for bad in ("front.example.test:8443", "10.42.0.10", "10.42.0.10:0", "10.42.0.10:65536", "10.42.0.10:80a", "10.42.0.10:", ":8443", "[10.42.0.10]:8443", "fd00::10:8443",
                    "[fd00::10]", "[fd00::10", "10.42.0.10:8443\x00", " 10.42.0.10:8443", "", "999.0.2.10:8443"):
            with self.subTest(bad=bad):
                result = self.refusal("FRONT_FORM", ENDPOINT, "--machine", MACHINE, "--front", bad, "--plan")
                self.assertIn("--front 10.42.0.10:8443", result["error"]["message"])

    def test_an_ipv6_front_is_accepted_when_bracketed(self) -> None:
        (self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json").unlink()
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"[fd00::10]:{PORT}", "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(f"https://[fd00::10]:{PORT}/v1", plan["url_after"])

    def test_front_without_machine_is_refused(self) -> None:
        self.refusal("FRONT_FORM", ENDPOINT, "--front", f"10.42.0.10:{PORT}", "--plan")

    def test_identity_mismatch_at_the_live_check(self) -> None:
        self.models = ("another-model",)
        self.refusal("IDENTITY", ENDPOINT, "--machine", MACHINE, "--plan")

    def test_catalog_mismatch_at_the_live_check(self) -> None:
        self.models = ("example-model", "second-model")
        self.refusal("IDENTITY", ENDPOINT, "--machine", MACHINE, "--plan")

    def test_unknown_endpoint_and_empty_form(self) -> None:
        self.refusal("UNKNOWN", "nothing-here", "--machine", MACHINE, "--plan")
        self.refusal("FORM", ENDPOINT, "--plan")

    def test_confirm_needs_a_plan_form(self) -> None:
        self.refusal("FORM", ENDPOINT, "--machine", MACHINE)


class ClientCertificate(TlsWorld):
    def setUp(self) -> None:
        super().setUp()
        status, done = self.move()
        self.assertEqual(0, status, done)

    def client(self, *words: str) -> tuple[int, dict]:
        status, plan = self.tls(ENDPOINT, *words, "--plan")
        if status != 4:
            return status, plan
        return self.tls(ENDPOINT, *words, "--confirm", plan["digest"])

    def test_set_then_clear(self) -> None:
        certificate, key = self.files()
        status, done = self.client("--client-certificate", certificate, "--client-key", key)
        self.assertEqual(0, status, done)
        entry = self.entries()[0]
        self.assertEqual((certificate, key), (entry["client_certificate"], entry["client_key"]))
        self.assertEqual(f"https://{FRONT}:{PORT}/v1", self.url())
        status, done = self.client("--clear-client-certificate")
        self.assertEqual(0, status, done)
        self.assertEqual({"address": FRONT, "port": PORT, "mode": "machine", "machine_id": MACHINE}, self.entries()[0])

    def test_moving_again_keeps_explicit_paths(self) -> None:
        certificate, key = self.files()
        self.assertEqual(0, self.client("--client-certificate", certificate, "--client-key", key)[0])
        self.front(port=9443)
        status, done = self.move()
        self.assertEqual(0, status, done)
        self.assertEqual([(certificate, key)], [(e["client_certificate"], e["client_key"]) for e in self.entries()])

    def test_both_or_neither(self) -> None:
        certificate, key = self.files()
        for words, missing in ((("--client-certificate", certificate), "--client-key"), (("--client-key", key), "--client-certificate")):
            result = self.refusal("CLIENT_PAIR", ENDPOINT, *words, "--plan")
            self.assertIn(missing, result["error"]["message"])

    def test_unreadable_missing_and_relative_paths(self) -> None:
        certificate, key = self.files()
        self.refusal("CLIENT_FILE", ENDPOINT, "--client-certificate", str(self.root / "missing.crt"), "--client-key", key, "--plan")
        self.refusal("CLIENT_FILE", ENDPOINT, "--client-certificate", str(self.root), "--client-key", key, "--plan")
        self.refusal("CLIENT_PATH", ENDPOINT, "--client-certificate", "client.crt", "--client-key", key, "--plan")
        Path(certificate).chmod(0)
        try:
            if not os.access(certificate, os.R_OK):
                self.refusal("CLIENT_FILE", ENDPOINT, "--client-certificate", certificate, "--client-key", key, "--plan")
        finally:
            Path(certificate).chmod(0o600)

    def test_key_readable_by_group_or_others_is_refused(self) -> None:
        certificate, key = self.files()
        for mode in (0o640, 0o604, 0o660):
            Path(key).chmod(mode)
            result = self.refusal("CLIENT_KEY_MODE", ENDPOINT, "--client-certificate", certificate, "--client-key", key, "--plan")
            self.assertIn(f"chmod 600 {key}", result["error"]["message"])

    def test_certificate_writable_by_group_or_others_is_refused(self) -> None:
        certificate, key = self.files()
        for mode in (0o666, 0o664, 0o646):
            Path(certificate).chmod(mode)
            result = self.refusal("CLIENT_CERT_MODE", ENDPOINT, "--client-certificate", certificate, "--client-key", key, "--plan")
            self.assertIn(f"chmod go-w {certificate}", result["error"]["message"])
        Path(certificate).chmod(0o644)
        self.assertEqual(4, self.tls(ENDPOINT, "--client-certificate", certificate, "--client-key", key, "--plan")[0])

    def test_a_policy_whose_tls_entry_no_longer_matches_the_endpoint_fails_closed(self) -> None:
        # the plain refusal in build() for "no machine entry at this address" is a second line of defence: the policy load already refuses this shape, and nothing is changed
        body = self.body()
        body["inference_network_policy"]["tls"][0]["port"] = PORT + 1
        self.write(body)
        before = self.config.read_bytes()
        certificate, key = self.files()
        status, result = self.tls(ENDPOINT, "--client-certificate", certificate, "--client-key", key, "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(before, self.config.read_bytes())

    def test_set_and_clear_together_are_refused(self) -> None:
        certificate, key = self.files()
        self.refusal("FORM", ENDPOINT, "--client-certificate", certificate, "--client-key", key, "--clear-client-certificate", "--plan")

    def test_a_half_set_entry_is_repaired_by_clearing(self) -> None:
        body = self.body()
        body["inference_network_policy"]["tls"][0]["client_key"] = str(self.root / "client.key")
        self.write(body)
        status, done = self.client("--clear-client-certificate")
        self.assertEqual(0, status, done)
        self.assertNotIn("client_key", self.entries()[0])


class ClientFileLocation(TlsWorld):
    """ECO-D-071 Sol S3: the files are read again at every connection (a renewal rewrites them), so their contents are not bound; who may write the file and its folder is what is checked,
    after symbolic links are resolved, at the plan and again just before the configuration is replaced."""

    def setUp(self) -> None:
        super().setUp()
        status, done = self.move()
        self.assertEqual(0, status, done)

    def args(self, certificate: str, key: str) -> tuple[str, ...]:
        return ENDPOINT, "--client-certificate", certificate, "--client-key", key

    def folder_with_files(self, name: str, mode: int = 0o700) -> tuple[Path, str, str]:
        folder = self.root / name
        folder.mkdir()
        certificate, key = folder / "client.crt", folder / "client.key"
        certificate.write_text("x")
        key.write_text("y")
        certificate.chmod(0o644)
        key.chmod(0o600)
        folder.chmod(mode)
        return folder, str(certificate), str(key)

    def stranger(self):
        """The controller's user is somebody else, so files made here look as if another user owns them."""
        if os.geteuid() == 0:
            self.skipTest("root owns everything the check allows")
        return patch.object(setup_endpoint_tls, "_controller_uid", return_value=os.geteuid() + 4242)

    def plan_then_confirm_with(self, certificate: str, key: str, between=None) -> tuple[int, dict]:
        status, plan = self.tls(*self.args(certificate, key), "--plan")
        self.assertEqual(4, status, plan)
        if between is not None:
            between()
        return self.tls(*self.args(certificate, key), "--confirm", plan["digest"])

    def test_a_folder_others_can_write_is_refused_at_plan(self) -> None:
        folder, certificate, key = self.folder_with_files("shared", 0o770)
        result = self.refusal("CLIENT_DIR_MODE", *self.args(certificate, key), "--plan")
        self.assertIn(f"chmod go-w {folder}", result["error"]["message"])
        folder.chmod(0o702)
        self.refusal("CLIENT_DIR_MODE", *self.args(certificate, key), "--plan")

    def link_in(self, name: str, mode: int) -> tuple[Path, str, str]:
        """Good files in a safe folder, reached through links that sit in a folder with the given mode."""
        _, certificate, key = self.folder_with_files(name + "-real")
        links = self.root / (name + "-links")
        links.mkdir()
        (links / "client.crt").symlink_to(certificate)
        (links / "client.key").symlink_to(key)
        links.chmod(mode)
        return links, str(links / "client.crt"), str(links / "client.key")

    def test_a_link_in_a_folder_others_can_write_is_refused_at_plan(self) -> None:
        links, certificate, key = self.link_in("lk", 0o777)
        result = self.refusal("CLIENT_DIR_MODE", *self.args(certificate, key), "--plan")
        self.assertIn(f"chmod go-w {links}", result["error"]["message"])
        self.assertIn(certificate, result["error"]["message"])

    def test_a_link_folder_that_became_unsafe_between_plan_and_confirm_is_refused_and_nothing_changes(self) -> None:
        links, certificate, key = self.link_in("lk-late", 0o700)
        before = self.config.read_bytes()
        status, result = self.plan_then_confirm_with(certificate, key, lambda: links.chmod(0o770))
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_CLIENT_DIR_MODE", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())

    def test_a_link_in_a_safe_folder_to_a_good_file_passes(self) -> None:
        _, certificate, key = self.link_in("lk-ok", 0o700)
        self.assertEqual(4, self.tls(*self.args(certificate, key), "--plan")[0])

    def test_a_file_or_folder_owned_by_somebody_else_is_refused_at_plan(self) -> None:
        folder, certificate, key = self.folder_with_files("owned")
        with self.stranger():
            result = self.refusal("CLIENT_FILE_OWNER", *self.args(certificate, key), "--plan")
            self.assertIn(f"chown {os.geteuid() + 4242} {certificate}", result["error"]["message"])
            self.assertIn(certificate, result["error"]["message"])
        # the file is the controller's own but the folder is not
        with patch.object(setup_endpoint_tls, "_controller_uid", return_value=os.geteuid()), \
                patch.object(setup_endpoint_tls.os, "stat", side_effect=self.fake_folder_owner(folder)):
            result = self.refusal("CLIENT_DIR_OWNER", *self.args(certificate, key), "--plan")
            self.assertIn(f"chown {os.geteuid()} {folder}", result["error"]["message"])

    def fake_folder_owner(self, folder: Path):
        real = os.stat

        def stat(path, *arguments, **keywords):
            result = real(path, *arguments, **keywords)
            if os.fspath(path) == str(folder):
                values = list(result)
                values[4] = os.geteuid() + 4242
                return os.stat_result(values)
            return result
        return stat

    def test_a_link_is_judged_by_where_it_leads(self) -> None:
        folder, certificate, key = self.folder_with_files("elsewhere", 0o770)        # the real files sit in a folder others can write
        links = self.root / "links"
        links.mkdir(mode=0o700)
        (links / "client.crt").symlink_to(certificate)
        (links / "client.key").symlink_to(key)
        result = self.refusal("CLIENT_DIR_MODE", *self.args(str(links / "client.crt"), str(links / "client.key")), "--plan")
        message = result["error"]["message"]
        self.assertIn(f"chmod go-w {folder}", message)                    # the resolved folder is named
        self.assertIn(str(folder / "client.crt"), message)                # and the resolved file, with the given path beside it
        self.assertIn(str(links / "client.crt"), message)
        folder.chmod(0o700)
        self.assertEqual(4, self.tls(*self.args(str(links / "client.crt"), str(links / "client.key")), "--plan")[0])
        Path(key).chmod(0o640)                                              # a link to a key others can read
        result = self.refusal("CLIENT_KEY_MODE", *self.args(str(links / "client.crt"), str(links / "client.key")), "--plan")
        self.assertIn(f"chmod 600 {key}", result["error"]["message"])

    def test_a_folder_that_became_unsafe_between_plan_and_confirm_is_refused_and_nothing_changes(self) -> None:
        folder, certificate, key = self.folder_with_files("late")
        before = self.config.read_bytes()
        status, result = self.plan_then_confirm_with(certificate, key, lambda: folder.chmod(0o770))
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_CLIENT_DIR_MODE", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual({"address": FRONT, "port": PORT, "mode": "machine", "machine_id": MACHINE}, self.entries()[0])

    def test_a_file_that_became_unsafe_between_plan_and_confirm_is_refused(self) -> None:
        folder, certificate, key = self.folder_with_files("late-file")
        before = self.config.read_bytes()
        status, result = self.plan_then_confirm_with(certificate, key, lambda: Path(key).chmod(0o644))
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_CLIENT_KEY_MODE", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())

    def test_the_apply_itself_checks_again_just_before_replacing(self) -> None:
        # the confirm's own re-plan passes; only the last check in apply sees the change (the folder is made unsafe after the re-plan, as a race would)
        folder, certificate, key = self.folder_with_files("race")
        status, plan = self.tls(*self.args(certificate, key), "--plan")
        self.assertEqual(4, status, plan)
        settings = Settings.from_root(self.root)
        built = setup_endpoint_tls.build(settings, endpoint_id=ENDPOINT, machine=None, front=None, client_certificate=certificate, client_key=key, clear_client=False, reason=None, seams=self.seams())
        before = self.config.read_bytes()
        records = Path(settings.runtime_dir) / setup_endpoint_tls.RECORD_TLS
        kept = sorted(records.iterdir())
        folder.chmod(0o770)
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            setup_endpoint_tls.apply(settings, built, actor="alice")
        self.assertIn("CLIENT_DIR_MODE", repr(caught.exception.__dict__) + str(caught.exception))
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual(kept, sorted(records.iterdir()), "a refusal leaves no record of a change that was not made")

    def test_an_owner_change_between_plan_and_confirm_is_refused(self) -> None:
        folder, certificate, key = self.folder_with_files("late-owner")
        if os.geteuid() == 0:
            self.skipTest("root owns everything the check allows")
        before = self.config.read_bytes()
        status, plan = self.tls(*self.args(certificate, key), "--plan")
        self.assertEqual(4, status, plan)
        with self.stranger():
            status, result = self.tls(*self.args(certificate, key), "--confirm", plan["digest"])
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_CLIENT_FILE_OWNER", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())

    def test_contents_are_not_bound_so_a_renewal_does_not_break_the_confirm(self) -> None:
        folder, certificate, key = self.folder_with_files("renewal")
        status, done = self.plan_then_confirm_with(certificate, key, lambda: (Path(certificate).write_text("renewed"), Path(key).write_text("renewed")))
        self.assertEqual(0, status, done)
        self.assertEqual(certificate, self.entries()[0]["client_certificate"])


class WrongFront(TlsWorld):
    """ECO-D-071 Sol S5: a mistyped first-time --front is put right by the same command with the right one; the first-time output names it."""

    def test_the_first_time_plan_and_confirm_name_the_command_and_it_works(self) -> None:
        (self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json").unlink()        # first time: nothing recorded
        wrong = f"{FRONT}:{PORT + 7}"
        status, plan = self.tls(ENDPOINT, "--machine", MACHINE, "--front", wrong, "--plan")
        self.assertEqual(4, status, plan)
        words = " ".join(plan["next"])
        self.assertIn(f"setup endpoint tls {ENDPOINT} --machine {MACHINE} --front RIGHT-ADDRESS:PORT --plan", words)
        self.assertNotIn("restart it", words)
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--front", wrong, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertIn("--front RIGHT-ADDRESS:PORT", " ".join(done["next"]))
        self.assertEqual(f"https://{FRONT}:{PORT + 7}/v1", self.url())
        status, again = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"{FRONT}:{PORT}", "--plan")
        self.assertEqual(4, status, again)
        status, done = self.tls(ENDPOINT, "--machine", MACHINE, "--front", f"{FRONT}:{PORT}", "--confirm", again["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(f"https://{FRONT}:{PORT}/v1", self.url())
        self.assertEqual([(FRONT, PORT)], [(e["address"], e["port"]) for e in self.entries()])


class NotMachineMode(TlsWorld):
    def test_client_flags_on_a_plain_http_endpoint_are_refused(self) -> None:
        certificate, key = self.files()
        self.refusal("NOT_MACHINE", ENDPOINT, "--client-certificate", certificate, "--client-key", key, "--plan")
        self.refusal("NOT_MACHINE", ENDPOINT, "--clear-client-certificate", "--plan")

    def test_client_flags_on_a_pinned_endpoint_are_refused(self) -> None:
        pin_host = "192.168.60.5"
        body = self.body()
        body["inference_network_policy"]["private_targets"].append(pin_host)
        body["inference_network_policy"]["tls"] = [{"address": pin_host, "port": 8443, "mode": "pinned", "pin_sha256": hashlib.sha256(b"x").hexdigest()}]
        body["inference_endpoints"]["endpoints"][0]["url"] = f"https://{pin_host}:8443/v1"
        self.write(body)
        certificate, key = self.files()
        self.refusal("NOT_MACHINE", ENDPOINT, "--client-certificate", certificate, "--client-key", key, "--plan")


class HalfSetMessage(TlsWorld):
    def test_the_connect_time_refusal_names_the_guided_command(self) -> None:
        entry = inference_policy.TlsEntry(address=FRONT, port=PORT, mode="machine", machine_id=MACHINE, client_certificate="/x/c.crt")
        policy = InferenceNetworkPolicy.from_body({"private_targets": [FRONT], "tls": [entry.to_body()]}).bound_to(self.state)
        (self.state / "machine-ca").mkdir(exist_ok=True)
        (self.state / "machine-ca" / "authority.crt").write_bytes(Authority("Example Machine CA").certificate.public_bytes(Encoding.PEM))
        (self.state / "machine-ca" / "authority.crt").chmod(0o644)
        with self.assertRaises(Exception) as caught:
            inference_policy.tls_context(policy, policy.tls[0])
        text = str(caught.exception)
        self.assertIn("forgecommand setup endpoint tls model-server-1 --client-certificate /etc/forgecommand/client.crt --client-key /etc/forgecommand/client.key --plan", text)
        self.assertIn("--clear-client-certificate", text)
