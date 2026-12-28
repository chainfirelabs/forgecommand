"""FC-21.4 (D-065, request B1): the files a job produced, listed with their size and SHA-256 and fetched from Git.

The shared contract suite (``tests/job_contract_suite.py``) proves what a client can observe against the fixture and the real service alike.  These tests look inside the real service: the kind of
change Git computes (including a rename), that bytes come from Git objects and never from a working tree, the bounded reader (``forgecommand.job_files``), the checks that fail closed (a commit that is
not there, a digest that does not match, a record that was not verified, an older attempt), and that a fetch is a read that writes nothing.  Every commit is real, in a throwaway repository.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from forgecommand import external_jobs, job_files
from forgecommand.job_files import JobFiles, safe_commit, safe_path
from tests import fast_fixtures
from tests.test_external_jobs import JobWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FilesWorld(JobWorld):
    def fetch(self, job_id: str, commit: str, path: str, token: str | None = None) -> tuple[int, dict, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request("GET", f"/api/v1/external-jobs/{job_id}/files?commit={commit}&path={quote(path, safe='')}", headers=self.bearer(token if token is not None else self.robot_token))
            response = connection.getresponse()
            return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
        finally:
            connection.close()

    def produced(self, files: list[dict], **over: object) -> tuple[str, str, str, dict]:
        """A job with one verified attempt that produced ``files``: ``(job id, base, candidate, result)``."""
        job_id = self.job()
        self.finish(job_id)
        base, candidate = self.candidate_for(files)
        self.record_attempt(job_id, base, candidate, [item["path"] for item in files], **over)
        return job_id, base, candidate, self.result(job_id)

    @staticmethod
    def listed(packet: dict) -> dict[str, dict]:
        return {item["ref"]: item for item in packet["artifacts"] if item["kind"] == "file"}


class ChangeKindTests(FilesWorld):
    def test_git_says_whether_each_file_was_added_modified_deleted_or_renamed(self) -> None:
        same = b"the same words in a renamed file, long enough for Git to see it is the same file\n" * 4
        before = {"docs/keep.md": ("100644", b"one\n"), "docs/old-name.md": ("100644", same), "docs/remove.md": ("100644", b"bye\n")}
        base = self.commit_of(before)
        after = {"docs/keep.md": ("100644", b"one\ntwo\n"), "docs/new-name.md": ("100644", same), "docs/added.md": ("100644", b"hello\n")}
        candidate = self.commit_of(after, base)
        job_id = self.job()
        self.finish(job_id)
        self.record_attempt(job_id, base, candidate, ["docs/keep.md", "docs/old-name.md", "docs/new-name.md", "docs/remove.md", "docs/added.md"])
        packet = self.result(job_id)
        self.assertEqual({"docs/keep.md": "MODIFIED", "docs/old-name.md": "DELETED", "docs/new-name.md": "RENAMED", "docs/remove.md": "DELETED", "docs/added.md": "ADDED"},
                         {item["path"]: item["change"] for item in packet["files_changed"]})
        self.assertEqual({"docs/keep.md", "docs/new-name.md", "docs/added.md"}, set(self.listed(packet)))      # (a renamed file exists at its new path; deleted files have no artifact)

    def test_the_change_stays_changed_when_git_cannot_say_and_no_file_is_invented(self) -> None:
        job_id = self.job()
        self.finish(job_id)
        self.record_attempt(job_id, "0" * 40, "1" * 40, ["docs/a.md"])      # (commits that are not in the repository)
        packet = self.result(job_id)
        self.assertEqual([{"path": "docs/a.md", "change": "CHANGED"}], packet["files_changed"])
        self.assertEqual({}, self.listed(packet))
        self.assertEqual("200", str(self.read(job_id, result=True)[0]))      # (the result is still served: only the file details are missing)

    def test_a_task_the_controller_did_not_verify_lists_no_files(self) -> None:
        base, candidate = self.candidate_for([{"path": "docs/a.md", "change": "ADDED", "data": b"a\n"}])
        job_id = self.job()
        self.finish(job_id)
        self.record_attempt(job_id, base, candidate, ["docs/a.md"], verified=False)
        packet = self.result(job_id)
        self.assertEqual(([], {}), (packet["files_changed"], self.listed(packet)))
        self.assertEqual(404, self.fetch(job_id, candidate, "docs/a.md")[0])


class ReadFromGitTests(FilesWorld):
    def test_the_bytes_come_from_the_git_object_and_never_from_a_working_tree(self) -> None:
        data = b"the committed bytes\n"
        job_id, _base, candidate, packet = self.produced([{"path": "docs/guide.md", "change": "ADDED", "data": data}])
        (self.repo / "docs").mkdir(exist_ok=True)
        (self.repo / "docs" / "guide.md").write_bytes(b"TAMPERED in the working tree\n")      # (what a worker could leave behind)
        artifact = self.listed(packet)["docs/guide.md"]
        status, headers, body = self.fetch(job_id, candidate, "docs/guide.md")
        self.assertEqual((200, data, digest(data)), (status, body, headers["x-content-sha256"]))
        self.assertEqual(digest(data), artifact["sha256"])

    def test_paths_with_unusual_characters_are_matched_literally(self) -> None:
        files = [{"path": "docs/[x]*.md", "change": "ADDED", "data": b"star\n"}, {"path": "docs/xa.md", "change": "ADDED", "data": b"plain\n"}, {"path": "docs/été notes.md", "change": "ADDED", "data": "accent\n".encode()},
                 {"path": "-leading-dash.md", "change": "ADDED", "data": b"dash\n"}]
        job_id, _base, candidate, packet = self.produced(files)
        self.assertEqual({item["path"] for item in files}, set(self.listed(packet)))
        for item in files:
            with self.subTest(path=item["path"]):
                link = self.listed(packet)[item["path"]]["fetch"]
                status, _h, body = self.get_bytes(link)
                self.assertEqual((200, item["data"]), (status, body))

    def get_bytes(self, link: str) -> tuple[int, dict, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request("GET", link, headers=self.bearer(self.robot_token))
            response = connection.getresponse()
            return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
        finally:
            connection.close()

    def test_more_files_than_one_git_call_carries_are_all_listed_with_the_right_digest(self) -> None:
        files = [{"path": f"docs/part-{number:03d}.md", "change": "ADDED", "data": f"part {number}\n".encode()} for number in range(130)]
        _job, _base, _candidate, packet = self.produced(files)
        listed = self.listed(packet)
        self.assertEqual(130, len(listed))
        self.assertTrue(all(listed[item["path"]]["sha256"] == digest(item["data"]) for item in files))

    def test_only_the_latest_verified_attempt_is_listed_and_an_older_commit_is_not_served(self) -> None:
        first_files = [{"path": "docs/first.md", "change": "ADDED", "data": b"first try\n"}]
        job_id, _base, first, _packet = self.produced(first_files, status="REWORK")
        second_base, second = self.candidate_for([{"path": "docs/second.md", "change": "ADDED", "data": b"second try\n"}])
        self.record_attempt(job_id, second_base, second, ["docs/second.md"], number=2)
        packet = self.result(job_id)
        self.assertEqual({"docs/second.md"}, set(self.listed(packet)))
        self.assertEqual(404, self.fetch(job_id, first, "docs/first.md")[0])
        self.assertEqual(200, self.fetch(job_id, second, "docs/second.md")[0])
        self.assertEqual({1, 2}, {item["attempt_number"] for item in packet["producers"] if item["role"] == "implementation"})      # (every attempt is still listed as a producer)

    def test_a_link_and_a_submodule_have_no_digest_and_no_fetch_link_and_are_never_read(self) -> None:
        job_id, _base, candidate, packet = self.produced([{"path": "docs/latest.md", "change": "ADDED", "type": "symlink", "data": b"../../etc/passwd"},
                                                          {"path": "vendor/lib", "change": "ADDED", "type": "submodule", "data": b""}])
        listed = self.listed(packet)
        self.assertEqual(("symlink", None, 16), (listed["docs/latest.md"]["type"], listed["docs/latest.md"]["sha256"], listed["docs/latest.md"]["size"]))
        self.assertEqual(("submodule", None, None), (listed["vendor/lib"]["type"], listed["vendor/lib"]["sha256"], listed["vendor/lib"]["size"]))
        self.assertTrue(all("fetch" not in item for item in listed.values()))
        with mock.patch.object(JobFiles, "read_blob", side_effect=AssertionError("a link or a submodule must never be read")):
            for path in listed:
                self.assertEqual(404, self.fetch(job_id, candidate, path)[0])

    def test_a_file_too_large_to_hash_is_listed_with_its_size_only_and_its_fetch_is_413(self) -> None:
        """Two limits, scaled down: over the fetch limit a file is refused with 413; over the hash limit it is also listed with no digest and no link, and the fetch of that pair is still 413, not 404."""
        with mock.patch.object(job_files, "MAX_HASH_BYTES", 20), mock.patch.object(external_jobs, "MAX_FETCH_BYTES", 10):
            job_id, _base, candidate, packet = self.produced([{"path": "data/huge.bin", "change": "ADDED", "data": b"x" * 21}, {"path": "data/large.bin", "change": "ADDED", "data": b"y" * 15},
                                                              {"path": "data/small.bin", "change": "ADDED", "data": b"z" * 10}])
            listed = self.listed(packet)
            self.assertEqual((21, None), (listed["data/huge.bin"]["size"], listed["data/huge.bin"]["sha256"]))
            self.assertNotIn("fetch", listed["data/huge.bin"])
            self.assertEqual((15, digest(b"y" * 15)), (listed["data/large.bin"]["size"], listed["data/large.bin"]["sha256"]))
            self.assertIn("fetch", listed["data/large.bin"])
            self.assertIn("fetch", listed["data/small.bin"])
            huge = self.fetch(job_id, candidate, "data/huge.bin")
            self.assertEqual((413, "too_large"), (huge[0], json.loads(huge[2])["error"]))
            self.assertIn("too large for the controller to hash", json.loads(huge[2])["message"])
            large = self.fetch(job_id, candidate, "data/large.bin")
            self.assertEqual(413, large[0])
            self.assertIn("SHA-256 are in the job's result", json.loads(large[2])["message"])
            self.assertEqual((200, b"z" * 10), self.fetch(job_id, candidate, "data/small.bin")[::2])

    def test_a_digest_is_compared_with_the_one_the_result_lists_and_a_bad_commit_never_reaches_git(self) -> None:
        job_id, base, candidate, packet = self.produced([{"path": "docs/guide.md", "change": "ADDED", "data": b"the committed bytes\n"}])
        git = self.controller.git
        for bad in ("--output=x", "HEAD", "main", base[:10], "", base.upper()):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                JobFiles.name_status(git, self.repo, bad, candidate)
            with self.subTest(candidate=bad), self.assertRaises(ValueError):
                JobFiles.name_status(git, self.repo, base, bad)
        self.assertEqual({"docs/guide.md": "ADDED"}, JobFiles.name_status(git, self.repo, base, candidate))
        listed = self.listed(packet)["docs/guide.md"]["sha256"]
        with mock.patch.object(JobFiles, "digest", side_effect=AssertionError("the fetch must use the listed digest, not hash the object again")):
            status, headers, _body = self.fetch(job_id, candidate, "docs/guide.md")
        self.assertEqual((200, listed), (status, headers["x-content-sha256"]))

    def test_a_file_that_no_longer_matches_its_digest_is_not_sent(self) -> None:
        job_id, _base, candidate, _packet = self.produced([{"path": "docs/guide.md", "change": "ADDED", "data": b"the committed bytes\n"}])
        with mock.patch.object(JobFiles, "read_blob", return_value=b"not what was hashed\n"):
            status, _h, body = self.fetch(job_id, candidate, "docs/guide.md")
        self.assertEqual(500, status)
        self.assertEqual("internal_error", json.loads(body)["error"])
        self.assertNotIn(b"not what was hashed", body)

    def test_the_fetch_is_a_read_that_writes_nothing(self) -> None:
        job_id, _base, candidate, _packet = self.produced([{"path": "docs/guide.md", "change": "ADDED", "data": b"x\n"}])
        tables = ("controller_intents", "external_jobs", "external_job_events", "audit_events", "attempts")
        before = [self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in tables]
        for _ in range(3):
            self.assertEqual(200, self.fetch(job_id, candidate, "docs/guide.md")[0])
        self.assertEqual(before, [self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in tables])

    def test_a_person_who_may_read_the_job_may_fetch_its_files_and_another_automation_principal_may_not(self) -> None:
        job_id, _base, candidate, _packet = self.produced([{"path": "docs/guide.md", "change": "ADDED", "data": b"x\n"}])
        self.assertEqual(200, self.fetch(job_id, candidate, "docs/guide.md", self.phone)[0])
        self.assertEqual(404, self.fetch(job_id, candidate, "docs/guide.md", self.other_token)[0])

    def test_the_artifact_and_the_fetch_agree_on_every_byte_of_a_large_file(self) -> None:
        data = bytes(range(256)) * 4096      # 1 MiB with every byte value, to prove nothing is decoded or translated on the way
        job_id, _base, candidate, packet = self.produced([{"path": "data/all-bytes.bin", "change": "ADDED", "data": data}])
        status, headers, body = self.fetch(job_id, candidate, "data/all-bytes.bin")
        self.assertEqual((200, data), (status, body))
        self.assertEqual(self.listed(packet)["data/all-bytes.bin"]["sha256"], headers["x-content-sha256"])


class ShapeChecksTests(unittest.TestCase):
    def test_a_commit_is_a_full_lower_case_object_id_and_a_path_is_a_plain_relative_one(self) -> None:
        self.assertTrue(safe_commit("a" * 40) and safe_commit("b" * 64))
        for bad in ("a" * 39, "A" * 40, "g" * 40, "", None, 5, "a" * 40 + "\n", "HEAD", "main", "a" * 40 + ":x"):
            self.assertFalse(safe_commit(bad), repr(bad))
        for good in ("a.md", "docs/a.md", "docs/é.md", "-dash.md", "a b/c d.md", "[x]*.md"):
            self.assertTrue(safe_path(good), good)
        for bad in ("", "/a", "../a", "a/..", "a/../b", ".", "./a", "a//b", "a/", "a\\b", "a\x00b", "a\nb", "x" * 1025, None, 3):
            self.assertFalse(safe_path(bad), repr(bad))

    def test_the_limits_are_ten_mebibytes_to_fetch_and_a_larger_bound_to_hash(self) -> None:
        self.assertEqual(10 * 1024 * 1024, job_files.MAX_FETCH_BYTES)
        self.assertGreater(job_files.MAX_HASH_BYTES, job_files.MAX_FETCH_BYTES)


class CacheTests(FilesWorld):
    def test_an_entry_is_read_once_per_commit_and_path(self) -> None:
        _job, _base, candidate, _packet = self.produced([{"path": "docs/a.md", "change": "ADDED", "data": b"a\n"}])
        git = self.controller.git
        reader = JobFiles(git)
        runs = []
        original = reader._run
        reader._run = lambda *args: runs.append(args[1]) or original(*args)      # type: ignore[method-assign]
        first = reader.entries(self.repo, candidate, ["docs/a.md", "docs/missing.md"])
        second = reader.entries(self.repo, candidate, ["docs/a.md", "docs/missing.md"])
        self.assertEqual(first, second)
        self.assertEqual({"docs/a.md"}, set(first))
        self.assertEqual(["ls-tree"], runs)      # (the second call, and the path that is not there, came from the cache)

    def test_the_cache_is_bounded(self) -> None:
        reader = JobFiles(self.controller.git)
        with mock.patch.object(job_files, "CACHE_LIMIT", 3):
            _job, _base, candidate, _packet = self.produced([{"path": f"docs/{number}.md", "change": "ADDED", "data": b"x\n"} for number in range(6)])
            for number in range(6):
                reader.entries(self.repo, candidate, [f"docs/{number}.md"])
        self.assertLessEqual(len(reader._cache), 4)


if __name__ == "__main__":
    unittest.main()
