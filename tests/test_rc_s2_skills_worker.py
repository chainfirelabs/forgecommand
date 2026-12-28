"""RC-S2: the worker half of assigned skills.

The controller sends the files of every skill a step's packet lists as the ``skills`` input (``{"files": [{path, sha256, bytes, data}]}``).  The worker checks every file against the
frozen listing in the packet (``capabilities.skills[].files``), writes them read-only under ``.forgecommand/skills/<id>/`` and keeps them out of version control.  Any mismatch stops the
step before the agent starts.  A step without skills runs exactly as before, and the machine report and the pod report list the ``skills`` feature.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import worker_protocol
from forgecommand.worker import pod as pod_module
from forgecommand.worker.client import ControllerClient
from forgecommand.worker.executor import INPUT_CAPS, JobAborted, JobExecution, JobFailed, validate_grant
from forgecommand.worker.selftest import facts as worker_facts
from forgecommand.worker.workcopy import WorkCopy
from tests import test_px11_worker_receive_bound as bound
from tests.fast_fixtures import make_repository

SKILL = b"# Tidy\n\nKeep each change small.\n"
NOTE = b"A second file of the package.\n"
DOCUMENT = b"hello\n"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def capabilities(**files: bytes) -> dict:
    """A frozen capabilities block with one skill ``demo`` holding the given package files (default: SKILL.md and notes/extra.md)."""
    chosen = files or {"SKILL.md": SKILL, "notes/extra.md": NOTE}
    return {"skills": [{"id": "demo", "digest": "d" * 64, "files": [{"path": path, "digest": digest(data), "size_bytes": len(data)} for path, data in chosen.items()]}]}


def item(path: str, data: bytes, **changes: object) -> dict:
    entry = {"path": path, "sha256": digest(data), "bytes": len(data), "data": base64.b64encode(data).decode()}
    entry.update(changes)
    return entry


def good_input() -> dict:
    return {"files": [item(".forgecommand/skills/demo/SKILL.md", SKILL), item(".forgecommand/skills/demo/notes/extra.md", NOTE)]}


def setUpModule() -> None:
    bound.setUpModule()


def tearDownModule() -> None:
    bound.tearDownModule()


class CutSource:
    """A scratch HTTPS server on an ephemeral 127.0.0.1 port: every GET gets a 200 head with the given Content-Length and then only the given bytes, and the connection is closed cleanly."""

    def __init__(self, declared: int, body: bytes) -> None:
        assert bound.CERT_DIR is not None
        self.declared, self.body = declared, body
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(f"{bound.CERT_DIR.name}/cert.pem", f"{bound.CERT_DIR.name}/key.pem")
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def accept_loop(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(connection,), daemon=True).start()

    def serve(self, connection: socket.socket) -> None:
        try:
            with self.context.wrap_socket(connection, server_side=True) as tls:
                request = b""
                while b"\r\n\r\n" not in request:
                    piece = tls.recv(4096)
                    if not piece:
                        return
                    request += piece
                tls.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {self.declared}\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + self.body)
                tls.unwrap()
        except (OSError, ssl.SSLError):
            pass

    def close(self) -> None:
        self.listener.close()


class World(unittest.TestCase):
    """A real working copy (a linked worktree of a one-commit repository) and a job whose preparation stops short of starting an agent."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        repository = root / "repo"
        make_repository(repository)
        self.copy = WorkCopy(root / "job")
        self.copy.work.parent.mkdir(parents=True)
        subprocess.run(["git", "-C", str(repository), "worktree", "add", "--detach", "-q", str(self.copy.work)], check=True, capture_output=True)
        self.copy.prepare = lambda bundle, base: None
        (self.copy.directory / "inputs").mkdir()
        self.started: list[object] = []

    def job(self, packet_capabilities: dict | None = None, **packet: object) -> JobExecution:
        job = object.__new__(JobExecution)
        job.live_questions = job.agent_configuration = False
        job.runner = SimpleNamespace(stop_guard_enabled=False)
        job.note = lambda *args, **kwargs: None
        body = {"attempt_id": "attempt-1", "result_template": {"model_identity": "m"}, **packet}
        if packet_capabilities is not None:
            body["capabilities"] = packet_capabilities
        job._local_packet = lambda: json.loads(json.dumps(body))
        job.grant = {"endpoint": "e"}
        job.config = SimpleNamespace(endpoint=lambda name: SimpleNamespace(model_identity="m"), agent_executable="/bin/true")
        job.directory = self.copy.directory
        job.workcopy = self.copy
        job.base_sha = "a" * 40
        job.after_prepare = lambda: None
        job._start_agent = lambda endpoint: self.started.append(endpoint)
        return job

    @staticmethod
    def prepare(job: JobExecution) -> None:
        job._prepare_and_start()

    def send(self, value: object) -> None:
        (self.copy.directory / "inputs" / "skills").write_text(json.dumps(value), encoding="utf-8")

    def refused(self, packet_capabilities: dict | None, sent: object = None, **packet: object) -> str:
        if sent is not None:
            self.send(sent)
        with self.assertRaises(JobFailed) as caught:
            self.prepare(self.job(packet_capabilities, **packet))
        self.assertEqual([], self.started, "the agent never starts")
        return str(caught.exception)

    def skills_folder(self) -> Path:
        return self.copy.work / ".forgecommand" / "skills"


class PlacedTests(World):
    def test_the_files_are_placed_read_only_under_the_skill_folder_and_kept_out_of_version_control(self) -> None:
        self.send(good_input())
        self.prepare(self.job(capabilities()))
        self.assertEqual(1, len(self.started), "the agent starts once the skills are in place")
        placed = self.skills_folder() / "demo"
        self.assertEqual(SKILL, (placed / "SKILL.md").read_bytes())
        self.assertEqual(NOTE, (placed / "notes" / "extra.md").read_bytes())
        for path in (placed / "SKILL.md", placed / "notes" / "extra.md"):
            self.assertEqual(0o444, stat.S_IMODE(path.lstat().st_mode), path.name)
        exclude = self.copy.git.info_exclude_path(self.copy.work)
        self.assertIn("/.forgecommand/", exclude.read_text(encoding="utf-8").splitlines())
        shown = subprocess.run(["git", "-C", str(self.copy.work), "status", "--porcelain", "--untracked-files=all"], check=True, capture_output=True, text=True).stdout
        self.assertEqual("", shown, "the skill files are not seen as changes")

    def test_skills_and_documents_are_placed_together(self) -> None:
        self.send(good_input())
        listing = [{"path": ".forgecommand/request-documents/01-a.txt", "name": "a.txt", "size_bytes": len(DOCUMENT), "digest": digest(DOCUMENT)}]
        (self.copy.directory / "inputs" / "documents").write_text(json.dumps({"files": [item(listing[0]["path"], DOCUMENT)]}), encoding="utf-8")
        self.prepare(self.job(capabilities(), request_context={"documents": listing}))
        self.assertEqual(1, len(self.started))
        self.assertEqual(DOCUMENT, (self.copy.work / listing[0]["path"]).read_bytes())
        self.assertEqual(SKILL, (self.skills_folder() / "demo" / "SKILL.md").read_bytes())

    def test_a_job_without_skills_runs_as_before(self) -> None:
        self.prepare(self.job())
        self.prepare(self.job({"skills": []}))
        self.assertEqual(2, len(self.started))
        self.assertFalse((self.copy.work / ".forgecommand").exists(), "nothing is placed")

    def test_the_input_cap_and_the_grant_take_the_skills_input(self) -> None:
        self.assertEqual(worker_protocol.MAX_SKILLS_BYTES, INPUT_CAPS["skills"])
        inputs = [{"name": name, "sha256": "a" * 64, "bytes": 1} for name in ("packet", "bundle", "skills")]
        validate_grant({"job_id": "j", "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": None, "lease_id": None, "packet_sha256": "a" * 64, "base_sha": "a" * 40,
                        "inputs": inputs, "heartbeat_seconds": 15, "lease_seconds": 120, "endpoint": "e"})


class RefusedTests(World):
    def assert_not_placed(self) -> None:
        self.assertFalse(self.skills_folder().exists(), "no skill file was written")

    def test_a_missing_input_is_refused_in_plain_words(self) -> None:
        reason = self.refused(capabilities())
        self.assertEqual("The step lists skills this machine was not sent, so it was not run.", reason)

    def test_an_input_the_step_does_not_list_is_refused(self) -> None:
        self.assertIn("does not list", self.refused(None, good_input()))
        self.assert_not_placed()

    def test_an_extra_path_is_refused(self) -> None:
        sent = good_input()
        sent["files"].append(item(".forgecommand/skills/demo/other.md", NOTE))
        self.assertIn("not the ones its packet lists", self.refused(capabilities(), sent))
        self.assert_not_placed()

    def test_a_missing_path_is_refused(self) -> None:
        sent = good_input()
        sent["files"].pop()
        self.assertIn("not the ones its packet lists", self.refused(capabilities(), sent))
        self.assert_not_placed()

    def test_a_repeated_path_is_refused(self) -> None:
        sent = good_input()
        sent["files"].append(sent["files"][0])
        self.assertIn("not the ones its packet lists", self.refused(capabilities(), sent))
        self.assert_not_placed()

    def test_a_wrong_sha256_is_refused(self) -> None:
        for changed in ({"sha256": "0" * 64}, {"data": base64.b64encode(b"# Tidy\n\nKeep each change big.\n").decode()}):
            sent = good_input()
            sent["files"][0].update(changed)
            self.assertIn("does not match", self.refused(capabilities(), sent), changed)
            self.assert_not_placed()

    def test_a_file_cut_short_in_transfer_is_refused(self) -> None:
        cut = SKILL[:-5]
        cut_data = base64.b64encode(cut).decode()
        for changed in ({"data": cut_data}, {"data": cut_data, "bytes": len(cut)}):      # only the body cut; and the size cut with it, digest still the full file's
            sent = good_input()
            sent["files"][0].update(changed)
            self.assertIn("does not match", self.refused(capabilities(), sent), changed)
            self.assert_not_placed()
        sent = good_input()
        sent["files"][0] = item(".forgecommand/skills/demo/SKILL.md", cut, sha256=digest(SKILL), bytes=len(SKILL))      # digest and size still describe the whole file
        self.assertIn("does not match", self.refused(capabilities(), sent))
        self.assert_not_placed()

    def test_a_frozen_digest_that_differs_is_refused(self) -> None:
        frozen = capabilities()
        frozen["skills"][0]["files"][0]["digest"] = "0" * 64
        self.assertIn("does not match", self.refused(frozen, good_input()))
        self.assert_not_placed()

    def test_a_wrong_size_is_refused(self) -> None:
        frozen = capabilities()
        frozen["skills"][0]["files"][0]["size_bytes"] += 1
        self.assertIn("does not match", self.refused(frozen, good_input()))
        sent = good_input()
        sent["files"][0]["bytes"] = len(SKILL) + 1
        self.assertIn("does not match", self.refused(capabilities(), sent))
        self.assert_not_placed()

    def test_a_skills_input_cut_short_in_transfer_is_dropped_and_the_job_is_handed_out_again(self) -> None:
        whole = json.dumps(good_input()).encode()
        part = whole[: len(whole) // 2]
        # (declared length, bytes sent, the reason the worker gives): a body that stops early under the granted length, then a short body that says so.
        for declared, sent, reason in ((len(whole), part, "cut short"), (len(part), part, "not the size the controller granted")):      # (RC-F1d: a body that stops under the granted length now says it was cut short)
            source = CutSource(declared, sent)
            self.addCleanup(source.close)
            client = ControllerClient("127.0.0.1", source.port, authority_path=Path(bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=10.0)
            job = self.job(capabilities())
            job.job_id = "job-1"
            job.transfers = 0
            job.stop_requested = threading.Event()
            job.runner = SimpleNamespace(stop_guard_enabled=False, stopping=threading.Event())
            job.grant = {"endpoint": "e", "inputs": [{"name": "skills", "sha256": digest(whole), "bytes": len(whole)}]}
            with self.assertRaises(JobAborted) as caught:
                job.download_inputs(client)
            self.assertIn("the controller hands the job out again", str(caught.exception))
            self.assertIn(reason, str(caught.exception))
            self.assertFalse((self.copy.directory / "inputs" / "skills").exists(), "the cut input is not kept")
            self.assertEqual(0, job.transfers)
            self.assertEqual([], self.started, "the job is not run")
            self.assert_not_placed()

    def test_data_that_is_not_strict_base64_is_refused(self) -> None:
        sent = good_input()
        sent["files"][0]["data"] = "not base64!"
        self.assertIn("does not match", self.refused(capabilities(), sent))
        self.assert_not_placed()

    def test_an_input_that_cannot_be_read_is_refused(self) -> None:
        for sent in ({"files": "x"}, {"files": [None]}, [], {"files": [{"path": 3}]}):
            self.assertRegex(self.refused(capabilities(), sent), "was not (run|started)", sent)
        (self.copy.directory / "inputs" / "skills").write_text("{not json", encoding="utf-8")
        self.assertIn("cannot be read", self.refused(capabilities()))
        self.assert_not_placed()

    def test_a_listing_that_cannot_be_read_is_refused(self) -> None:
        for frozen in ({"skills": "x"}, {"skills": [{"id": "demo"}]}, {"skills": [{"id": "demo", "digest": "d" * 64, "files": [{"path": "a", "digest": "x", "size_bytes": True}]}]},
                       {"skills": [{"id": "Bad Id", "digest": "d" * 64, "files": [{"path": "SKILL.md", "digest": digest(SKILL), "size_bytes": len(SKILL)}]}]}):
            self.assertRegex(self.refused(frozen, good_input()), "was not (run|started)", frozen)
        self.assert_not_placed()

    def test_a_path_that_escapes_the_skill_folder_is_refused(self) -> None:
        outside = Path(self.temp.name) / "escape.md"
        for package_path in ("../escape.md", "../../escape.md", "./SKILL.md", "/etc/escape.md", "a\\b.md", "a\x00b.md", "a\x07b.md", "a//b.md"):
            sent = {"files": [item(f".forgecommand/skills/demo/{package_path}", SKILL)]}
            self.assertIn("so the", self.refused(capabilities(**{package_path: SKILL}), sent), package_path)
            self.assert_not_placed()
        self.assertFalse(outside.exists())
        sent = {"files": [item("/abs/SKILL.md", SKILL)]}
        self.assertIn("not the ones its packet lists", self.refused(capabilities(SKILL_md=SKILL), sent))

    def test_a_path_under_another_skill_id_is_refused(self) -> None:
        sent = {"files": [item(".forgecommand/skills/other/SKILL.md", SKILL)]}
        self.assertIn("not the ones its packet lists", self.refused(capabilities(**{"SKILL.md": SKILL}), sent))
        self.assert_not_placed()

    def test_a_link_at_the_target_is_refused_and_nothing_is_written_through_it(self) -> None:
        elsewhere = Path(self.temp.name) / "elsewhere"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.copy.work / ".forgecommand")
        self.assertIn("so the", self.refused(capabilities(), good_input()))
        self.assertEqual([], list(elsewhere.iterdir()), "nothing was written through the link")

    def test_more_bytes_than_the_cap_are_refused(self) -> None:
        big = b"x" * (worker_protocol.MAX_SKILLS_BYTES + 1)
        sent = {"files": [item(".forgecommand/skills/demo/SKILL.md", big)]}
        self.assertIn("larger than this worker accepts", self.refused(capabilities(**{"SKILL.md": big}), sent))
        self.assert_not_placed()


class FeatureTests(unittest.TestCase):
    def test_this_build_reports_the_skills_feature(self) -> None:
        self.assertEqual(("skills",), worker_protocol.WORKER_FEATURES)

    def test_the_machine_report_carries_the_feature(self) -> None:
        reported = worker_facts(None, SimpleNamespace(agent_executable=None))
        self.assertEqual(["skills"], reported["features"])
        worker_protocol.validate("facts", reported)

    def test_the_pod_report_carries_the_feature(self) -> None:
        body = pod_module.pod_report_body(tripwire_ok=True, tripwire_detail="", checked=2, running="sandbox", measured={"user_namespace": True, "uid_map": "0 1 2"},
                                          self_test={name: {"ok": True, "detail": "x"} for name in ("sandbox", "network", "read_only_root")})
        self.assertEqual(["skills"], body["features"])
        worker_protocol.validate("podReport", body)


if __name__ == "__main__":
    unittest.main()
