"""FC-UPLOAD-INTENT W1: one file upload carried by an intent.

Frozen here: the staging store (private directory and files, a running SHA-256, nothing partial left behind, ids that are random and never paths), what is judged before any body byte is read
(purpose, who, size, quota, free disk), the binding of an upload to its own account, session and purpose, the one-sentence refusal, single use, the sweeps (start, tick, session end), the content
checks, the step-up purposes, and, with one test-only purpose, the whole path: stage, resolve in validate, a preview whose digest covers the file's SHA-256, a confirm that spends the file once, and
a refused confirm that leaves it.  Every test builds a scratch controller; the only port is the scratch listener the world opens.  File content is never in a log, an audit row or an error.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import logging
import os
import socket
import stat
import tempfile
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

from forgecommand import request_authority, service as service_module, step_up as step_up_module, uploads
from forgecommand.intents import IntentForbidden, IntentInvalid, IntentSpec, Principal, TOKEN_PRESETS
from tests import fast_fixtures
from tests.password_world import PasswordWorld

SECRET_BODY = b'{"marker": "UPLOAD-CONTENT-MARKER-7f3a", "value": 1}'
PURPOSE = "upload.test"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def names_in(folder: Path) -> list[str]:
    """What the folder holds; a folder the controller has already removed holds nothing (it can vanish between a check and the listing)."""
    try:
        return sorted(item.name for item in folder.iterdir())
    except FileNotFoundError:
        return []


class NamesInTests(unittest.TestCase):
    def test_a_folder_that_is_gone_lists_as_empty(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            gone = Path(scratch) / "uploads"
            self.assertEqual([], names_in(gone))
            gone.mkdir()
            (gone / "part").write_bytes(b"x")
            self.assertEqual(["part"], names_in(gone))


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


def chunks(data: bytes, size: int = 7):
    for index in range(0, len(data), size):
        yield data[index:index + size]


class StoreCase(unittest.TestCase):
    """The staging store alone, on a scratch runtime directory with a fixed clock."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.clock = Clock()
        self.free = 10 * 1024 ** 3
        self.store = uploads.Uploads(Path(self.temp.name) / "runtime", clock=self.clock, disk_free=lambda _path: self.free)
        self.purpose = uploads.Purpose("p.test", 1024, uploads.json_object_check(bounded=True))

    def put(self, data: bytes = SECRET_BODY, *, account: str = "acct-1", session: str = "ps-aaaa", purpose: uploads.Purpose | None = None, name: str | None = "export.json") -> dict:
        purpose = purpose or self.purpose
        ticket = self.store.admit(account=account, session=session, purpose=purpose, length=len(data))
        return self.store.stage(ticket, name, chunks(data))

    def resolve(self, staged: dict, **override: object):
        args = {"account": "acct-1", "session": "ps-aaaa", "purpose": "p.test", "upload_id": staged["upload_id"], "sha256": staged["sha256"], **override}
        return self.store.resolve(**args)

    def files(self) -> list[str]:
        return sorted(os.listdir(self.store.directory)) if self.store.directory.exists() else []


class StageTests(StoreCase):
    def test_a_staged_upload_is_private_hashed_and_named_by_a_random_id(self) -> None:
        staged = self.put()
        self.assertEqual(sha(SECRET_BODY), staged["sha256"])
        self.assertRegex(staged["upload_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.store.directory).st_mode))
        for name in (staged["upload_id"], staged["upload_id"] + ".json"):
            info = os.lstat(self.store.directory / name)
            self.assertEqual(0o600, stat.S_IMODE(info.st_mode), name)
            self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(sorted([staged["upload_id"], staged["upload_id"] + ".json"]), self.files())
        self.assertEqual(set(staged), {"upload_id", "sha256", "size", "purpose", "name", "expires_at"})
        self.assertNotEqual(self.put()["upload_id"], staged["upload_id"])

    def test_the_directory_is_made_private_whatever_the_umask(self) -> None:
        old = os.umask(0)
        try:
            self.put()
        finally:
            os.umask(old)
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.store.directory).st_mode))

    def test_a_client_name_is_display_text_never_a_path(self) -> None:
        staged = self.put(name="../../../etc/passwd\x00 x")
        self.assertNotIn("/", staged["name"])
        self.assertTrue(all(name.startswith(staged["upload_id"]) for name in self.files()))
        self.assertEqual("", uploads.clean_name(None))
        self.assertEqual(200, len(uploads.clean_name("a" * 500)))

    def test_a_short_body_an_overrun_and_a_sender_that_stops_leave_nothing(self) -> None:
        for body, length in ((SECRET_BODY[:10], len(SECRET_BODY)), (SECRET_BODY + b"x", len(SECRET_BODY))):
            ticket = self.store.admit(account="acct-1", session="ps-aaaa", purpose=self.purpose, length=length)
            with self.assertRaises(uploads.UploadRefused):
                self.store.stage(ticket, None, chunks(body))
            self.assertEqual([], self.files())

        def broken():
            yield SECRET_BODY[:5]
            raise TimeoutError("sender stopped")
        ticket = self.store.admit(account="acct-1", session="ps-aaaa", purpose=self.purpose, length=len(SECRET_BODY))
        with self.assertRaises(TimeoutError):
            self.store.stage(ticket, None, broken())
        self.assertEqual([], self.files())
        self.assertEqual(0, len(self.store._tickets), "the reserved place is given back")  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature

    def test_a_body_is_never_held_whole(self) -> None:
        seen = []
        big = uploads.Purpose("p.big", 3 * 1024 * 1024, None)
        data = os.urandom(2 * 1024 * 1024 + 5)

        def feed():
            for index in range(0, len(data), uploads.CHUNK_BYTES):
                piece = data[index:index + uploads.CHUNK_BYTES]
                seen.append(len(piece))
                yield piece
        ticket = self.store.admit(account="acct-1", session="ps-aaaa", purpose=big, length=len(data))
        staged = self.store.stage(ticket, None, feed())
        self.assertLessEqual(max(seen), uploads.CHUNK_BYTES)
        self.assertEqual(sha(data), staged["sha256"])
        resolved = self.store.resolve(account="acct-1", session="ps-aaaa", purpose="p.big", upload_id=staged["upload_id"], sha256=staged["sha256"])
        with self.assertRaises(uploads.UploadUnavailable):
            self.store.read(resolved)      # (more than a megabyte is never read into memory; a consumer streams it)
        with self.store.open_verified(resolved) as handle:
            self.assertEqual(data[:100], handle.read(100))


class ContentCheckTests(StoreCase):
    def refused(self, body: bytes, purpose: uploads.Purpose | None = None) -> str:
        purpose = purpose or uploads.PURPOSES["fleet.import"]
        ticket = self.store.admit(account="acct-1", session="ps-aaaa", purpose=purpose, length=len(body))
        with self.assertRaises(uploads.UploadRefused) as caught:
            self.store.stage(ticket, None, chunks(body, 4096))
        self.assertEqual([], self.files(), "a failed check deletes the file")
        return str(caught.exception)

    def test_json_purposes_take_one_strict_utf8_object(self) -> None:
        for body in (b"[1,2]", b'"text"', b"null", b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b"\xff\xfe{}", b"{", b'{"a":' + b"[" * 40 + b"]" * 40 + b"}", b"[" * 100000):
            self.assertIn("not a single JSON object", self.refused(body), body[:30])
        for body in (b'{"a":"' + b"x" * 5000 + b'"}', b'{"a":[' + b",".join(b"1" for _ in range(70)) + b"]}"):
            self.assertIn("not a single JSON object", self.refused(body), "the contract bounds apply to the manifests")
        staged = self.put(b'{"a":{"b":[1,2,{"c":null}]}}', purpose=uploads.PURPOSES["fleet.import"])
        self.assertEqual(uploads.PURPOSES["fleet.import"].name, staged["purpose"])

    def test_settings_and_policy_files_are_held_to_the_depth_rule_not_the_manifest_bounds(self) -> None:
        wide = b'{"rules":[' + b",".join(b"1" for _ in range(500)) + b"]}"
        self.put(wide, purpose=uploads.PURPOSES["settings.import"])
        self.store.sweep_start()
        self.assertIn("not a single JSON object", self.refused(b'{"a":' + b"[" * 40 + b"]" * 40 + b"}", uploads.PURPOSES["settings.import"]))

    def test_the_limits_are_the_contract_table(self) -> None:
        limits = {name: item.limit for name, item in uploads.PURPOSES.items()}
        manifest = 256 * 1024
        for name in ("fleet.import", "machine.import", "endpoint.import", "qualification.record", "qualification.supersede", "benchmark.target.import", "adapter.register"):
            self.assertEqual(manifest, limits[name], name)
        self.assertEqual(1024 * 1024, limits["settings.import"])
        self.assertNotIn("policy.import", limits, "policy files import at the workstation this release")
        self.assertEqual(256 * 1024, limits["skills.add"], "PX-1e: one SKILL.md")
        self.assertIsNone(uploads.purpose_named("skills.change"), "a purpose that is not registered is refused")
        self.assertIsNone(uploads.purpose_named(["fleet.import"]))

    def test_bundle_import_is_not_an_upload_purpose(self) -> None:
        """S2: a bundle import is the command line's (it needs the controller lock a running controller holds), so staging for it is refused like any unregistered purpose."""
        self.assertIsNone(uploads.purpose_named("repo.import_bundle"))
        self.assertNotIn("repo.import_bundle", uploads.PURPOSES)
        self.assertFalse(hasattr(uploads, "bundle_signature_check"))

    def test_the_declared_size_is_judged_before_any_byte(self) -> None:
        with self.assertRaises(uploads.UploadRefused) as caught:
            self.store.admit(account="a", session="s", purpose=self.purpose, length=1025)
        self.assertEqual("too_large", caught.exception.kind)
        with self.assertRaises(uploads.UploadRefused):
            self.store.admit(account="a", session="s", purpose=self.purpose, length=0)
        self.assertEqual([], self.files())


class QuotaTests(StoreCase):
    def test_a_person_may_hold_eight_uploads_and_twice_the_largest_limit(self) -> None:
        for _ in range(uploads.MAX_PER_PERSON):
            self.put()
        with self.assertRaises(uploads.UploadRefused) as caught:
            self.put()
        self.assertEqual("unavailable", caught.exception.kind)
        self.assertIn("cannot keep another uploaded file", str(caught.exception))
        self.put(account="acct-2")      # (another person is not held up)
        small = uploads.Purpose("p.small", 100, None)
        self.store.drop_session("ps-aaaa")
        self.put(b"x" * 100, account="acct-3", purpose=small)
        self.put(b"x" * 100, account="acct-3", purpose=small)
        with self.assertRaises(uploads.UploadRefused):
            self.put(b"x" * 100, account="acct-3", purpose=small)      # (2 x 100 bytes held)

    def test_the_controller_holds_at_most_sixty_four_uploads(self) -> None:
        with mock.patch.object(uploads, "MAX_PER_PERSON", 1000):
            for index in range(uploads.MAX_CONTROLLER_UPLOADS):
                self.put(account=f"acct-{index}")
            with self.assertRaises(uploads.UploadRefused):
                self.put(account="one-more")

    def test_ordinary_bytes_and_one_large_upload_are_bounded_separately(self) -> None:
        with mock.patch.object(uploads, "MAX_CONTROLLER_BYTES", 1500):
            self.put(b'{"a":"' + b"x" * 900 + b'"}', account="a1")
            with self.assertRaises(uploads.UploadRefused):
                self.put(b'{"a":"' + b"x" * 900 + b'"}', account="a2")
        large = uploads.Purpose("p.large", 2 * 1024 * 1024, None)
        first = self.store.admit(account="a1", session="s", purpose=large, length=10)
        with self.assertRaises(uploads.UploadRefused):
            self.store.admit(account="a2", session="s", purpose=large, length=10)      # one large upload at a time, controller-wide (a reserved place counts)
        self.store.release(first)
        self.store.admit(account="a2", session="s", purpose=large, length=10)

    def test_a_staged_upload_counts_as_large_by_its_purposes_limit_not_its_size(self) -> None:
        """S8: a large-limit purpose staged with a small file is still the controller's one large upload."""
        large = uploads.Purpose("p.large", 2 * 1024 * 1024, None)
        uploads.register_test_purpose(large)
        self.addCleanup(uploads.unregister_test_purpose, "p.large")
        staged = self.put(b"tiny", account="a1", purpose=large)
        self.assertEqual(4, staged["size"])
        with self.assertRaises(uploads.UploadRefused):
            self.store.admit(account="a2", session="s", purpose=large, length=10)
        self.assertTrue(uploads.is_large("p.large", 4))
        self.assertFalse(uploads.is_large("settings.import", 5000000))      # (a registered purpose of ordinary limit is ordinary whatever the size)
        self.store.drop_session("ps-aaaa")
        self.store.admit(account="a2", session="s", purpose=large, length=10)

    def test_the_body_deadline_follows_the_declared_length_and_stays_under_the_purpose_maximum(self) -> None:
        short = uploads.deadline_seconds(1, 1024 ** 3)
        self.assertLess(short, uploads.DEADLINE_BASE_SECONDS + 1)
        self.assertGreater(uploads.deadline_seconds(10 * 1024 * 1024, 1024 ** 3), short)
        self.assertEqual(uploads.DEADLINE_CAP_SECONDS, uploads.deadline_seconds(10 ** 12, 10 ** 12))
        self.assertLessEqual(uploads.deadline_seconds(1024 * 1024, 1024), uploads.DEADLINE_BASE_SECONDS + 1024 / uploads.SECONDS_PER_BYTE_FLOOR)

    def test_free_disk_is_judged_before_the_body_and_a_full_disk_refuses_the_upload(self) -> None:
        self.free = uploads.FREE_SPACE_RESERVE + len(SECRET_BODY) - 1
        with self.assertRaises(uploads.UploadRefused) as caught:
            self.put()
        self.assertEqual("unavailable", caught.exception.kind)
        self.assertEqual([], self.files())
        self.free = uploads.FREE_SPACE_RESERVE + len(SECRET_BODY)
        self.put()


class ResolveTests(StoreCase):
    def test_the_owner_session_purpose_and_digest_must_all_match(self) -> None:
        staged = self.put()
        self.assertEqual(staged["upload_id"], self.resolve(staged).upload_id)
        for override in ({"account": "acct-2"}, {"session": "ps-bbbb"}, {"purpose": "p.other"}, {"sha256": sha(b"other")}, {"upload_id": "0" * 32}, {"upload_id": "../x"},
                         {"sha256": "nothex"}, {"upload_id": None}, {"account": ""}):
            with self.assertRaises(uploads.UploadUnavailable, msg=override) as caught:
                self.resolve(staged, **override)
            self.assertEqual(uploads.UNAVAILABLE, str(caught.exception))

    def test_an_upload_expires_after_an_hour(self) -> None:
        staged = self.put()
        self.clock.now += uploads.EXPIRY_SECONDS - 1
        self.resolve(staged)
        self.clock.now += 1
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged)

    def test_a_changed_staged_file_fails_closed_even_when_the_size_is_the_same(self) -> None:
        staged = self.put()
        path = self.store.directory / staged["upload_id"]
        path.write_bytes(b"x" * len(SECRET_BODY))
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged)

    def test_a_link_a_loose_mode_and_a_hard_link_are_refused(self) -> None:
        staged = self.put()
        path = self.store.directory / staged["upload_id"]
        resolved = self.resolve(staged)
        os.chmod(path, 0o640)
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged)
        with self.assertRaises(uploads.UploadUnavailable):
            self.store.read(resolved)
        os.chmod(path, 0o600)
        self.resolve(staged)
        os.link(path, Path(self.temp.name) / "second-name")
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged)
        os.unlink(Path(self.temp.name) / "second-name")
        copy = Path(self.temp.name) / "copy"
        copy.write_bytes(SECRET_BODY)
        path.unlink()
        path.symlink_to(copy)      # a link where the file should be
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged)
        with self.assertRaises(uploads.UploadUnavailable):
            self.store.read(resolved)

    def test_a_linked_or_loose_sidecar_is_refused(self) -> None:
        staged = self.put()
        side = self.store.directory / (staged["upload_id"] + ".json")
        os.chmod(side, 0o644)
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged)
        os.chmod(side, 0o600)
        text = side.read_bytes()
        side.unlink()
        elsewhere = Path(self.temp.name) / "side-copy"
        elsewhere.write_bytes(text)
        side.symlink_to(elsewhere)
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged)

    def test_a_sidecar_naming_other_bytes_is_refused(self) -> None:
        staged = self.put()
        side = self.store.directory / (staged["upload_id"] + ".json")
        record = json.loads(side.read_text())
        record["sha256"] = sha(b"other")
        side.write_text(json.dumps(record))
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged, sha256=sha(b"other"))      # (sidecar and param agree, the bytes do not)

    def test_single_use(self) -> None:
        staged = self.put()
        resolved = self.resolve(staged)
        self.assertTrue(self.store.consume(resolved))
        self.assertEqual([], self.files())
        self.assertFalse(self.store.consume(resolved))
        with self.assertRaises(uploads.UploadUnavailable):
            self.resolve(staged)


class SweepTests(StoreCase):
    def test_start_removes_everything_staged_partial_and_orphaned_and_nothing_else(self) -> None:
        self.put()
        self.put(account="acct-2")
        directory = self.store.directory
        (directory / ("a" * 32 + ".part")).write_bytes(b"partial")
        (directory / ("b" * 32)).write_bytes(b"orphan data")
        (directory / ("c" * 32 + ".json")).write_text("{}")
        (directory / ("d" * 32 + ".json.part")).write_text("{")
        (directory / "keep-me.txt").write_text("not ours")
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("outside")
        (directory / ("e" * 32)).symlink_to(outside)
        self.store.sweep_start()
        self.assertEqual(["keep-me.txt"], self.files())
        self.assertEqual("outside", outside.read_text(), "a link in the directory is removed, never followed")

    def test_the_tick_removes_expired_orphans_and_ended_sessions_in_bounded_amounts(self) -> None:
        old = self.put()
        self.clock.now += uploads.EXPIRY_SECONDS + 1
        fresh = self.put(account="acct-2", session="ps-live")
        gone = self.put(account="acct-3", session="ps-dead")
        removed = self.store.sweep_tick(live_session=lambda session: session == "ps-live")
        self.assertEqual(2, removed)
        self.assertEqual(sorted([fresh["upload_id"], fresh["upload_id"] + ".json"]), self.files())
        self.assertNotIn(gone["upload_id"], "".join(self.files()))
        self.assertNotIn(old["upload_id"], "".join(self.files()))
        with mock.patch.object(uploads, "SWEEP_PER_TICK", 3):
            for index in range(6):
                self.put(account=f"acct-x{index}")
            self.clock.now += uploads.EXPIRY_SECONDS + 1
            self.store.sweep_tick()
            self.assertGreater(len(self.files()), 0, "the work of one tick is bounded")
        self.store.sweep_tick()
        self.store.sweep_tick()
        self.assertEqual([], self.files())

    def test_a_tick_never_removes_an_upload_that_is_being_staged(self) -> None:
        ticket = self.store.admit(account="acct-1", session="ps-aaaa", purpose=self.purpose, length=10)
        directory = self.store.directory
        (directory / (ticket.upload_id + ".part")).write_bytes(b"half")
        (directory / ticket.upload_id).write_bytes(b"renamed, no sidecar yet")
        self.store.sweep_tick()
        self.assertEqual(2, len(self.files()))
        self.store.release(ticket)
        self.store.sweep_tick()
        self.assertEqual([], self.files())

    def test_ending_a_session_removes_only_that_sessions_uploads(self) -> None:
        mine = self.put(session="ps-gone")
        other = self.put(account="acct-2", session="ps-kept")
        self.assertEqual(2, self.store.drop_session("ps-gone"))
        self.assertEqual(sorted([other["upload_id"], other["upload_id"] + ".json"]), self.files())
        self.assertNotIn(mine["upload_id"], "".join(self.files()))

    def test_a_directory_that_is_not_ours_is_never_swept(self) -> None:
        outside = Path(self.temp.name) / "elsewhere"
        outside.mkdir()
        (outside / ("a" * 32 + ".part")).write_bytes(b"x")
        (Path(self.temp.name) / "runtime").mkdir()
        (Path(self.temp.name) / "runtime" / "uploads").symlink_to(outside)
        self.assertEqual(0, self.store.sweep_start())
        self.assertEqual(1, len(os.listdir(outside)))
        with self.assertRaises(uploads.UploadRefused):
            self.store.admit(account="a", session="s", purpose=self.purpose, length=5)


class StepUpPurposeTests(unittest.TestCase):
    def test_the_import_purposes_are_step_up_purposes_with_a_plan_digest_target(self) -> None:
        for purpose in ("settings.import", "fleet.import", "repo.import_bundle"):
            self.assertIn(purpose, step_up_module.PURPOSES)
            rules = step_up_module.RULES[purpose]
            self.assertTrue(rules.target_ok("a" * 64))
            self.assertFalse(rules.target_ok("short"))
            fields = step_up_module.check_fields({"purpose": purpose, "target": "a" * 64, "password": "x"}, has_password=True, has_authenticator=False)
            self.assertEqual((purpose, "a" * 64), fields[:2])
            self.assertEqual(purpose, step_up_module.purpose_of({"purpose": purpose}))
        memory = step_up_module.StepUpProofs(lambda: datetime.now(UTC))
        proof, _record = memory.issue(session="ps-1", account_id="acct", purpose="settings.import", target="b" * 64, method="password")
        with self.assertRaises(step_up_module.StepUpRefused):
            memory.consume(proof, session="ps-1", account_id="acct", purpose="fleet.import", target="b" * 64)


class UploadWorld(PasswordWorld):
    """Alex (an administrator) signed in with a password, with a live admin session, and one test-only intent that takes an upload: ``upload.test`` (admin, scope control:switch)."""

    def setUp(self) -> None:
        super().setUp()
        uploads.forget_stores()
        uploads.register_test_purpose(uploads.Purpose(PURPOSE, 4096, uploads.json_object_check(bounded=True)))
        self.addCleanup(uploads.unregister_test_purpose, PURPOSE)
        self.addCleanup(uploads.forget_stores)
        self.service.specs[PURPOSE] = IntentSpec("control:switch", False, self._validate, self._execute, self._facts, admin=True)
        patcher = mock.patch.dict(request_authority.INTENT_ACCESS, {PURPOSE: ("admin", None)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.applied: list[str] = []
        self.refuse_apply = False
        self.alex = self.sign_up("Alex")
        self.person = self.service.authenticate_session("Bearer " + self.alex["session"])
        self.name = self.use(self.alex)
        status, body = self.start_session(self.name)
        self.assertEqual(200, status, body)

    # ---- the test-only consumer: what a real one (settings.import and the rest) will do with the same four calls
    def _validate(self, target: str, params: dict) -> None:  # noqa: ARG002 - the test inspects private state / the stub keeps the overridden signature
        self.service.upload_for(PURPOSE, params)

    def _facts(self, target: str, params: dict) -> dict:  # noqa: ARG002 - the test inspects private state / the stub keeps the overridden signature
        resolved = self.service.upload_for(PURPOSE, params)
        data = json.loads(self.service.read_upload(resolved))
        return {"upload_sha256": resolved.sha256, "size": resolved.size, "name": resolved.name, "keys": sorted(data)}

    def _execute(self, principal: Principal, target: str, params: dict) -> dict:  # noqa: ARG002 - the test inspects private state / the stub keeps the overridden signature
        resolved = self.service.upload_for(PURPOSE, params)
        data = json.loads(self.service.read_upload(resolved))
        if self.refuse_apply:
            raise IntentInvalid("The change was refused (for the test).")
        self.applied.append(data["marker"])
        self.service.spend_upload(resolved)
        return {"applied": True}

    # ---- HTTP
    def runtime(self) -> Path:
        return Path(self.controller.settings.runtime_dir) / uploads.UPLOAD_DIRECTORY

    def upload(self, body: bytes, *, session: str | None = None, purpose: str | None = PURPOSE, name: str | None = "export.json", length: int | None = None,
               extra: dict | None = None) -> tuple[int, dict, dict]:
        headers = {"Authorization": "Bearer " + (session or self.alex["session"]), "Content-Length": str(len(body) if length is None else length), **(extra or {})}
        if purpose is not None:
            headers["X-ForgeCommand-Upload-Purpose"] = purpose
        if name is not None:
            headers["X-ForgeCommand-Upload-Name"] = name
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request("POST", "/api/v1/uploads", body=body, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, json.loads(raw)
        finally:
            connection.close()

    def staged(self, body: bytes = SECRET_BODY, **kwargs: object) -> dict:
        status, _h, answer = self.upload(body, **kwargs)
        self.assertEqual(200, status, answer)
        return answer

    def intent(self, staged: dict, *, principal: Principal | None = None, **extra: object) -> dict:
        principal = principal or self.person
        params = {"upload_id": staged["upload_id"], "upload_sha256": staged["sha256"], **extra}
        digest = self.service.precondition(PURPOSE, "upload", params, principal=principal)["precondition_digest"]
        envelope = self.service.new_envelope(PURPOSE, "upload", params, idempotency_key="up-" + os.urandom(6).hex(), precondition_digest=digest)
        return self.service.submit(principal, envelope)

    def second_person(self) -> tuple[dict, Principal]:
        answer = self.log_in("Alex")      # (a second sign-in of the same account is a different session)
        principal = self.service.authenticate_session("Bearer " + answer["session"])
        self.service.admin_sessions.start(token_id=principal.token_id, device=principal.principal_id, account=self.service.viewer(principal).account)
        return answer, principal

    def audit_text(self) -> str:
        return json.dumps([dict(row) for row in self.controller.db.query("SELECT * FROM audit_events WHERE event_type LIKE 'UPLOAD_%'")], default=str)


class RouteTests(UploadWorld):
    def test_a_signed_in_administrator_stages_a_file_and_the_answer_is_the_contract(self) -> None:
        status, _h, answer = self.upload(SECRET_BODY)
        self.assertEqual(200, status, answer)
        self.assertEqual({"schema_version", "upload_id", "sha256", "size", "purpose", "name", "expires_at"}, set(answer))
        self.assertEqual((sha(SECRET_BODY), len(SECRET_BODY), PURPOSE, "export.json"), (answer["sha256"], answer["size"], answer["purpose"], answer["name"]))
        self.assertTrue((self.runtime() / answer["upload_id"]).is_file())
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.runtime()).st_mode))

    def test_the_route_is_in_the_route_table_for_signed_in_listeners_only(self) -> None:
        from forgecommand import routes
        rows = [row for row in routes.ROUTES if row.method == "POST" and row.pattern == "/api/v1/uploads"]
        self.assertEqual(["uploads_post"], [row.handler for row in rows])
        self.assertEqual(routes.SIGNED_IN, rows[0].shapes)
        self.assertIn("/api/v1/uploads", service_module.UPLOADS_PATH)

    def test_what_may_not_upload_is_refused_before_the_body_and_the_connection_is_closed(self) -> None:
        # a token (D6), an unknown purpose, a purpose without an intent, no purpose: all judged with no body byte read
        token = self.bearer(self.people["alex-phone"])["Authorization"].split(" ", 1)[1]
        for kwargs, status in (({"session": token}, 403), ({"purpose": "fleet.import"}, 403), ({"purpose": "nonsense"}, 400), ({"purpose": None}, 400)):
            code, headers, answer = self.upload(SECRET_BODY, **kwargs)
            self.assertEqual(status, code, (kwargs, answer))
            self.assertEqual("close", headers.get("connection", "close").lower())
        self.assertEqual([], os.listdir(self.runtime()) if self.runtime().exists() else [])

    def test_a_missing_credential_is_refused(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/api/v1/uploads", body=SECRET_BODY, headers={"X-ForgeCommand-Upload-Purpose": PURPOSE})
        self.assertEqual(401, connection.getresponse().status)

    def test_read_only_emergency_and_automation_principals_are_refused_by_the_service(self) -> None:
        base = dict(kind="human", auth_method="token", via="session", token_id="ps-zzzz")
        for principal, words in ((Principal("session:x", scopes=frozenset({"read"}), **base), "read-only"),
                                 (Principal("emerg", "human", frozenset({"control:switch"}), "emergency", "tok"), "emergency"),
                                 (Principal("robot", "automation", frozenset(TOKEN_PRESETS["dashboard-actions"]), "token", "tok", "token"), "signed in with a password"),
                                 (Principal("dev", "human", frozenset(TOKEN_PRESETS["dashboard-actions"]), "token", "tok", "token"), "signed in with a password")):
            with self.assertRaises(IntentForbidden, msg=words) as caught:
                self.service.require_stage(principal, PURPOSE, 10)
            self.assertIn(words, str(caught.exception))

    def test_a_person_who_could_not_submit_the_intent_cannot_stage_for_it(self) -> None:
        """Alex's account is an administrator, but the admin session ends: the admin intent could not be submitted, so the upload is refused before the body."""
        self.service.admin_sessions.end(self.person.token_id, "test")
        status, _h, answer = self.upload(SECRET_BODY)
        self.assertEqual(403, status, answer)
        self.assertEqual([], os.listdir(self.runtime()) if self.runtime().exists() else [])

    def test_a_too_large_declared_size_is_refused_without_reading_a_body_byte(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall((f"POST /api/v1/uploads HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nAuthorization: Bearer {self.alex['session']}\r\n"
                          f"X-ForgeCommand-Upload-Purpose: {PURPOSE}\r\nContent-Length: {10 ** 12}\r\n\r\n").encode())      # (headers only: the answer comes without any body)
            first = sock.recv(4096).decode("latin-1")
        finally:
            sock.close()
        self.assertTrue(first.startswith("HTTP/1.0 413") or first.startswith("HTTP/1.1 413"), first[:60])
        self.assertEqual([], os.listdir(self.runtime()) if self.runtime().exists() else [])

    def test_no_query_no_chunked_no_file_set_and_a_content_length_are_required(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        base = {"Authorization": "Bearer " + self.alex["session"], "X-ForgeCommand-Upload-Purpose": PURPOSE}
        connection.request("POST", "/api/v1/uploads?x=1", body=SECRET_BODY, headers=base)
        self.assertEqual(400, connection.getresponse().status)
        connection.close()
        for extra in ({"Transfer-Encoding": "chunked"}, {"X-ForgeCommand-Upload-Set": "s1"}, {"X-ForgeCommand-Upload-Path": "SKILL.md"}):
            status, _h, _a = self.upload(SECRET_BODY, extra=extra)
            self.assertEqual(400, status, extra)
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        sock.sendall(f"POST /api/v1/uploads HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nAuthorization: Bearer {self.alex['session']}\r\nX-ForgeCommand-Upload-Purpose: {PURPOSE}\r\n\r\n".encode())
        self.assertIn(b" 400 ", sock.recv(4096).split(b"\r\n")[0])
        sock.close()

    def test_a_failed_content_check_answers_in_plain_words_and_keeps_nothing(self) -> None:
        status, _h, answer = self.upload(b'{"a":1,"a":2}')
        self.assertEqual(400, status, answer)
        self.assertIn("not a single JSON object", answer["message"])
        self.assertEqual([], os.listdir(self.runtime()))

    def test_a_sender_that_disconnects_mid_body_leaves_no_partial_file(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        sock.sendall((f"POST /api/v1/uploads HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nAuthorization: Bearer {self.alex['session']}\r\n"
                      f"X-ForgeCommand-Upload-Purpose: {PURPOSE}\r\nContent-Length: 400\r\n\r\n").encode() + b'{"half": ')
        time.sleep(0.3)
        sock.close()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and names_in(self.runtime()):
            time.sleep(0.1)
        self.assertEqual([], names_in(self.runtime()))
        self.assertEqual({}, self.service.uploads()._tickets)  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature

    def test_a_one_byte_declared_body_that_never_arrives_times_out_in_the_short_window(self) -> None:
        """S6: the deadline follows the declared Content-Length, so a tiny body that stops sending does not hold a place for the purpose's whole maximum."""
        started = time.monotonic()
        with mock.patch.object(uploads, "DEADLINE_BASE_SECONDS", 1.0):
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=15)
            try:
                sock.sendall((f"POST /api/v1/uploads HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nAuthorization: Bearer {self.alex['session']}\r\n"
                              f"X-ForgeCommand-Upload-Purpose: {PURPOSE}\r\nContent-Length: 1\r\n\r\n").encode())
                first = sock.recv(4096)
            finally:
                sock.close()
        self.assertLess(time.monotonic() - started, 8, "the one-byte body timed out in the short window")
        self.assertTrue(first.startswith(b"HTTP/1."), first[:40])
        self.assertNotIn(b" 200 ", first.split(b"\r\n")[0])
        time.sleep(0.3)
        self.assertEqual({}, self.service.uploads()._tickets)  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
        self.assertEqual([], os.listdir(self.runtime()))

    def test_the_staging_audit_carries_the_upload_id_and_the_intent_record_carries_the_upload(self) -> None:
        """S7: the staging audit line has the upload id; the accepted, completed and refused intent records (and a failed confirm's stored result) name the upload, never its content."""
        staged = self.staged()
        rows = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='UPLOAD_STAGED'")
        self.assertEqual(staged["upload_id"], json.loads(rows[0]["details_json"])["upload_id"])
        expected = {"upload_id": staged["upload_id"], "purpose": PURPOSE, "size": len(SECRET_BODY), "sha256": sha(SECRET_BODY), "name": "export.json"}
        self.refuse_apply = True
        failed = self.intent(staged)
        self.assertEqual("FAILED", failed["outcome"])
        self.assertEqual(expected, failed["upload"])
        for event in ("INTENT_ACCEPTED", "INTENT_COMPLETED"):
            found = [json.loads(row["details_json"]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type=?", (event,))]
            self.assertTrue(any(item.get("upload") == expected for item in found), (event, found))
        stored = self.controller.db.query("SELECT result_json FROM controller_intents WHERE intent_type=? ORDER BY created_at DESC LIMIT 1", (PURPOSE,))
        self.assertEqual(expected, json.loads(stored[0]["result_json"])["upload"])
        self.refuse_apply = False
        succeeded = self.intent(staged)
        self.assertEqual("SUCCEEDED", succeeded["outcome"])
        completed = [json.loads(row["details_json"]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='INTENT_COMPLETED' ORDER BY rowid DESC LIMIT 1")]
        self.assertEqual(expected, completed[0]["upload"])
        self.assertNotIn("UPLOAD-CONTENT-MARKER", self.everything_recorded())

    def test_staging_is_audited_without_content_or_name(self) -> None:
        self.staged()
        self.upload(b'{"a":1,"a":2}')
        rows = self.controller.db.query("SELECT event_type,details_json FROM audit_events WHERE event_type LIKE 'UPLOAD_%' ORDER BY rowid")
        self.assertEqual(["UPLOAD_STAGED", "UPLOAD_REFUSED"], [row["event_type"] for row in rows])
        first = json.loads(rows[0]["details_json"])
        self.assertEqual((PURPOSE, len(SECRET_BODY), sha(SECRET_BODY), "STAGED"), (first["purpose"], first["size"], first["sha256"], first["outcome"]))
        self.assertEqual(str(self.service.viewer(self.person).account["account_id"]), first["account_id"])
        self.assertNotIn("UPLOAD-CONTENT-MARKER", self.audit_text())
        self.assertNotIn("export.json", self.audit_text())

    def test_content_is_in_no_log_and_no_error(self) -> None:
        with self.assertLogs("forgecommand", level=logging.DEBUG) as logged:
            logging.getLogger("forgecommand").info("marker line so assertLogs has a record")
            self.staged()
            self.upload(b'{"UPLOAD-CONTENT-MARKER-7f3a": 1, "UPLOAD-CONTENT-MARKER-7f3a": 2}')
        self.assertNotIn("UPLOAD-CONTENT-MARKER", "\n".join(logged.output))
        status, _h, answer = self.upload(b'{"UPLOAD-CONTENT-MARKER-7f3a": 1, "UPLOAD-CONTENT-MARKER-7f3a": 2}')
        self.assertNotIn("UPLOAD-CONTENT-MARKER", json.dumps(answer))
        self.assertNotIn("UPLOAD-CONTENT-MARKER", self.everything_recorded())


class WholePathTests(UploadWorld):
    """3.2 to 3.4 with the test-only purpose: resolve in validate, preview digest covers the SHA-256, confirm spends the file once, a refused confirm leaves it."""

    def test_stage_preview_confirm_and_the_upload_is_spent_once(self) -> None:
        staged = self.staged()
        reading = self.service.precondition(PURPOSE, "upload", {"upload_id": staged["upload_id"], "upload_sha256": staged["sha256"]}, principal=self.person)
        self.assertEqual({"upload_sha256": sha(SECRET_BODY), "size": len(SECRET_BODY), "name": "export.json", "keys": ["marker", "value"]}, reading["facts"])
        self.assertEqual([], self.applied, "a preview writes nothing")
        outcome = self.intent(staged)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(["UPLOAD-CONTENT-MARKER-7f3a"], self.applied)
        self.assertEqual([], os.listdir(self.runtime()), "the confirm deleted the file and its sidecar")
        with self.assertRaises(IntentInvalid) as caught:
            self.intent(staged)
        self.assertEqual(uploads.UNAVAILABLE, str(caught.exception))
        self.assertEqual(1, len(self.applied))
        self.assertNotIn("UPLOAD-CONTENT-MARKER", self.everything_recorded())

    def test_the_plan_digest_covers_the_files_sha256(self) -> None:
        one = self.staged(b'{"marker": "one"}')
        two = self.staged(b'{"marker": "two"}')
        digests = []
        for staged in (one, two):
            digests.append(self.service.precondition(PURPOSE, "upload", {"upload_id": staged["upload_id"], "upload_sha256": staged["sha256"]}, principal=self.person)["precondition_digest"])
        self.assertNotEqual(digests[0], digests[1])
        # a preview of one file cannot be confirmed for the other: the digest the person reviewed is checked again at confirm
        params = {"upload_id": two["upload_id"], "upload_sha256": two["sha256"]}
        envelope = self.service.new_envelope(PURPOSE, "upload", params, idempotency_key="x-" + os.urandom(6).hex(), precondition_digest=digests[0])
        with self.assertRaises(Exception):
            self.service.submit(self.person, envelope)
        self.assertEqual([], self.applied)

    def test_a_refused_confirm_leaves_the_upload_for_a_retry_until_it_expires(self) -> None:
        staged = self.staged()
        self.refuse_apply = True
        outcome = self.intent(staged)
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertEqual([], self.applied)
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file(), "a refused confirm does not spend the upload")
        self.refuse_apply = False
        self.assertEqual("SUCCEEDED", self.intent(staged)["outcome"])
        self.assertEqual(1, len(self.applied))

    def test_another_session_of_the_same_account_cannot_use_the_upload(self) -> None:
        staged = self.staged()
        _answer, other = self.second_person()
        with self.assertRaises(IntentInvalid) as caught:
            self.service.precondition(PURPOSE, "upload", {"upload_id": staged["upload_id"], "upload_sha256": staged["sha256"]}, principal=other)
        self.assertEqual(uploads.UNAVAILABLE, str(caught.exception))
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file(), "a refusal never spends it")

    def test_another_account_cannot_use_the_upload(self) -> None:
        staged = self.staged()
        bob = self.service.authenticate_session("Bearer " + self.sign_up("team-reviewer")["session"])
        with self.assertRaises(IntentInvalid):
            self._as(bob, staged)

    def _as(self, principal: Principal, staged: dict) -> None:
        with self.service._acting_as(principal):  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
            self.service.upload_for(PURPOSE, {"upload_id": staged["upload_id"], "upload_sha256": staged["sha256"]})

    def test_a_different_purpose_and_a_wrong_digest_are_refused(self) -> None:
        staged = self.staged()
        with self.assertRaises(IntentInvalid):
            with self.service._acting_as(self.person):  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
                self.service.upload_for("settings.import", {"upload_id": staged["upload_id"], "upload_sha256": staged["sha256"]})
        with self.assertRaises(IntentInvalid):
            with self.service._acting_as(self.person):  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
                self.service.upload_for(PURPOSE, {"upload_id": staged["upload_id"], "upload_sha256": sha(b"x")})
        with self.assertRaises(IntentInvalid):
            with self.service._acting_as(self.person):  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
                self.service.upload_for(PURPOSE, {"upload_id": staged["upload_id"]})

    def test_an_expired_upload_is_refused(self) -> None:
        staged = self.staged()
        store = self.service.uploads()
        with mock.patch.object(store, "_clock", lambda: time.time() + uploads.EXPIRY_SECONDS + 5):
            with self.assertRaises(IntentInvalid) as caught:
                self._as(self.person, staged)
        self.assertEqual(uploads.UNAVAILABLE, str(caught.exception))

    def test_signing_out_removes_that_sessions_uploads(self) -> None:
        mine = self.staged()
        other_answer, other = self.second_person()
        theirs = self.staged(b'{"marker": "other"}', session=other_answer["session"])
        self.service.sign_out(self.person)
        left = os.listdir(self.runtime())
        self.assertEqual(sorted([theirs["upload_id"], theirs["upload_id"] + ".json"]), sorted(left))
        self.assertNotIn(mine["upload_id"], "".join(left))

    def test_the_maintenance_sweep_removes_the_uploads_of_a_session_that_ended_another_way(self) -> None:
        mine = self.staged()
        # (the bulk path, as when an account is disabled, has no per-session hook: the tick catches it)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE password_sessions SET ended_at='2026-01-01T00:00:00Z', ended_reason='test' WHERE session_id=?", (self.person.token_id[3:],))
        self.assertTrue((self.runtime() / mine["upload_id"]).exists())
        self.assertEqual(1, service_module._sweep_uploads(self.controller))  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
        self.assertEqual([], os.listdir(self.runtime()))

    def test_the_start_sweep_removes_every_staged_upload(self) -> None:
        self.staged()
        (self.runtime() / ("f" * 32 + ".part")).write_bytes(b"x")
        service_module._sweep_uploads(self.controller, at_start=True)  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
        self.assertEqual([], os.listdir(self.runtime()))


class RuntimeRowTests(unittest.TestCase):
    def test_a_controller_double_without_a_runtime_directory_is_skipped(self) -> None:
        self.assertEqual(0, service_module._sweep_uploads(mock.Mock(settings=mock.Mock(runtime_dir=None))))  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature


if __name__ == "__main__":
    unittest.main()
