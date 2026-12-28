"""PX-11 W3, controller side (ECO-D-156): the two global worker settings (D5 r1, D6) and the ``forget_projects`` command (D9 r1)."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import cli
from forgecommand.machine_ca import fingerprint_of
from forgecommand.project_cache import DEFAULT_CAP_BYTES, ProjectCache
from forgecommand.project_forget import COMMAND, ID_BASE, REQUESTED, RESULT, ProjectForgets
from forgecommand.pull_adapter import PullAdapter
from forgecommand.retained_release import COMMAND as RELEASE_COMMAND
from forgecommand.retained_release import ID_BASE as RELEASE_ID_BASE
from forgecommand.retained_release import is_release_result
from forgecommand import settings_store as ss
from forgecommand.settings_store import (DEFAULTS, PROJECT_CACHE_CAP, SettingsInvalid, SettingsStore, parse_value)
from forgecommand.errors import ConductorError
from forgecommand.worker_protocol import ProtocolError, validate
from tests.test_px11_r8_retained_release import FOLDER, MACHINE, RID, ReleaseWorld, setUpModule  # noqa: F401
from tests.worker_world import good_report

GIB, MIB = 1024 ** 3, 1024 ** 2
REPO_A, REPO_B = "example/forgecommand", "example/other"


class SettingsTests(unittest.TestCase):
    def test_defaults(self) -> None:
        self.assertEqual(10 * GIB, DEFAULTS[PROJECT_CACHE_CAP])
        self.assertEqual("workers.project_cache_cap_bytes", PROJECT_CACHE_CAP)
        self.assertNotIn("workers.max_full_bundle_bytes", DEFAULTS)
        self.assertIn(PROJECT_CACHE_CAP, ss.SETTING_WORDS)

    def test_the_cap_takes_zero_to_one_tib_and_units(self) -> None:
        self.assertEqual(0, parse_value(PROJECT_CACHE_CAP, 0))
        self.assertEqual(0, parse_value(PROJECT_CACHE_CAP, "0"))
        self.assertEqual(20 * GIB, parse_value(PROJECT_CACHE_CAP, "20GiB"))
        self.assertEqual(1024 ** 4, parse_value(PROJECT_CACHE_CAP, "1TiB"))
        for bad in (-1, 1024 ** 4 + 1, "2TiB", "lots", True, None, 1.5, "10 GB per machine"):
            with self.subTest(bad=bad), self.assertRaises(SettingsInvalid):
                parse_value(PROJECT_CACHE_CAP, bad)

    def test_a_document_stored_before_these_settings_still_reads_with_the_defaults(self) -> None:
        new = {PROJECT_CACHE_CAP}
        before = {key: value for key, value in DEFAULTS.items() if key not in new}
        self.assertEqual(ss.PRE_CACHE_KEYS, frozenset(before))
        values, stored = ss._strict_values(before)
        self.assertEqual(10 * GIB, values[PROJECT_CACHE_CAP])
        self.assertFalse(new & set(stored))
        older = {key: value for key, value in before.items() if key != ss.UNATTENDED_RENEWAL}
        self.assertEqual(10 * GIB, ss._strict_values(older)[0][PROJECT_CACHE_CAP])
        self.assertEqual(20 * GIB, ss._strict_values({**DEFAULTS, PROJECT_CACHE_CAP: 20 * GIB})[0][PROJECT_CACHE_CAP])

    def test_words(self) -> None:
        self.assertIn("off", ss.value_words(PROJECT_CACHE_CAP, 0))
        self.assertIn("10 GiB", ss.value_words(PROJECT_CACHE_CAP, 10 * GIB))


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class World(ReleaseWorld):
    def setUp(self) -> None:
        super().setUp()
        self.store = SettingsStore(self.db)
        self.cache.speaks_w3 = lambda _machine_id: True      # (these worlds' machine runs a W3 worker; NegotiationTests removes this and judges real inventories)
        self.forgets = ProjectForgets(self.db, project_cache=self.cache)

    def change_setting(self, key: str, value: object) -> None:
        record = self.store.current()
        self.store.change({key: value}, based_on=record.version, actor="Alex", reason="t", may_remove_lock=False)

    def ship(self, repository_id: str, sha: str, job: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES(?,'MACHINE_TEST',?,?,?,'OFFERED','m',?,?,'t')",
                               (job, MACHINE, job, "r-" + job, "a" * 40, "b" * 64))
            self.cache.record_shipped(connection, MACHINE, repository_id, sha, job, "2026-01-01T00:00:00+00:00")

    def rows(self, event: str = "") -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event,)) if event else []

    def bases(self) -> list[tuple[str, str]]:
        return [(row["repository_id"], row["base_sha"]) for row in self.db.query("SELECT repository_id,base_sha FROM machine_project_bases WHERE machine_id=? ORDER BY 1,2", (MACHINE,))]

    def inventory(self, *repositories: str) -> dict:
        return {"version": 1, "projects": [{"cache_key": "a" * 32, "repository_id": name, "object_format": "sha1", "cache_epoch": "b" * 32, "bases": ["1" * 40]} for name in repositories]}


class CapAtUseTests(World):
    def test_the_cache_cap_is_read_from_the_setting_at_each_use_not_frozen(self) -> None:
        cache = ProjectCache(self.db, self.controller.settings.runtime_dir, cap_source=lambda: SettingsStore(self.db).current().project_cache_cap_bytes)
        self.assertEqual(DEFAULT_CAP_BYTES, cache.cap_bytes)
        self.change_setting(PROJECT_CACHE_CAP, 3 * GIB)
        self.assertEqual(3 * GIB, cache.cap_bytes)
        self.change_setting(PROJECT_CACHE_CAP, 0)
        self.assertEqual(0, cache.cap_bytes)
        cache.cap_bytes = 5 * GIB      # (a fixed value, as the older tests set it)
        self.assertEqual(5 * GIB, cache.cap_bytes)

    def test_the_controller_builds_its_cache_and_adapter_from_the_settings(self) -> None:
        from forgecommand.kube_adapter import build_machine_adapter
        self.controller.project_cache = None
        adapter = build_machine_adapter(self.controller)
        cache = self.controller.project_cache
        self.assertEqual(DEFAULT_CAP_BYTES, cache.cap_bytes)
        self.change_setting(PROJECT_CACHE_CAP, 7 * GIB)
        self.assertEqual(7 * GIB, cache.cap_bytes)
        self.assertIsNotNone(adapter)

    def test_the_offer_to_the_worker_carries_the_current_cap(self) -> None:
        self.approve()
        cache = ProjectCache(self.db, self.controller.settings.runtime_dir, cap_source=lambda: SettingsStore(self.db).current().project_cache_cap_bytes)
        machine = {"machine_id": MACHINE, "transport": "tls", "kind": "WORKER", "job_id": None, "state": "APPROVED"}
        self.assertEqual(10 * GIB, cache.capability(machine)["cap_bytes"])
        self.change_setting(PROJECT_CACHE_CAP, 2 * GIB)
        self.assertEqual(2 * GIB, cache.capability(machine)["cap_bytes"])


class FullBundleTests(World):
    class FakeGit:
        def __init__(self, size: int) -> None:
            self.size = size

        def _run_hardened(self, checkout, *args, **kw):  # noqa: ANN001
            if args[0] == "bundle":
                with open(args[2], "wb") as handle:
                    handle.truncate(self.size)
            return mock.Mock(returncode=0, stderr=b"")

    def adapter(self, size: int) -> PullAdapter:
        return PullAdapter(self.db, self.controller.settings.runtime_dir, git=self.FakeGit(size), registry=mock.Mock())

    def test_a_full_bundle_over_512_mib_is_refused_on_every_path_and_512_mib_goes_through(self) -> None:
        directory = Path(self.controller.settings.runtime_dir)
        directory.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(ConductorError) as caught:
            self.adapter(513 * MIB)._bundle(mock.Mock(local_checkout=str(directory)), "a" * 40, "job-1", directory / "bundle-one")
        self.assertIn("512 MiB", str(caught.exception))
        self.assertNotIn("workers.max_full_bundle_bytes", str(caught.exception))
        self.assertFalse((directory / "bundle-one").exists(), "the refused bundle is removed")
        self.assertEqual(512 * MIB, self.adapter(512 * MIB)._bundle(mock.Mock(local_checkout=str(directory)), "a" * 40, "job-2", directory / "bundle-two")[1])


class ForgetWorld(World):
    def setUp(self) -> None:
        super().setUp()
        self.approve()
        self.report(FOLDER)

    def ask(self, ids: object = None, device: str = "alex-phone") -> dict:
        return self.must(device, "admin.machines.forget_projects", MACHINE, {"repository_ids": ids})["result"]


class ForgetTests(ForgetWorld):
    def test_the_queue_drops_the_rows_forgets_the_inventory_and_offers_no_incremental_after(self) -> None:
        self.ship(REPO_A, "a" * 40, "job-a")
        self.ship(REPO_B, "b" * 40, "job-b")
        self.cache.remember_inventory({"machine_id": MACHINE, "transport": "tls", "kind": "WORKER", "job_id": None, "state": "APPROVED"}, self.inventory(REPO_A, REPO_B))
        self.assertTrue(self.cache.has_inventory(MACHINE))
        made = self.ask([REPO_A])
        self.assertEqual([(REPO_B, "b" * 40)], self.bases(), "only the listed repository's rows are dropped")
        self.assertFalse(self.cache.has_inventory(MACHINE))
        self.assertEqual([], self.cache.select_prerequisites(MACHINE, REPO_A, "c" * 40, lambda sha: True), "nothing is selected for an incremental bundle")
        self.assertEqual(ID_BASE + self.rows(REQUESTED)[0]["audit_id"], made["command_id"])
        self.ask(None)
        self.assertEqual([], self.bases())

    def test_the_command_is_sent_with_its_params_until_the_result_and_then_never_again(self) -> None:
        made = self.ask([REPO_B, REPO_A])
        wire = [item for item in self.report(FOLDER)["commands"] if item["command"] == COMMAND]
        self.assertEqual([{"command_id": made["command_id"], "command": COMMAND, "params": {"repository_ids": [REPO_A, REPO_B]}, "requested_by": self.rows(REQUESTED)[0]["actor"]}], wire)
        self.assertEqual(1, len([item for item in self.report(FOLDER)["commands"] if item["command"] == COMMAND]), "repeated until its result arrives")
        done = {"command_id": made["command_id"], "command": COMMAND, "outcome": "forgotten", "detail": "2 deleted", "forgotten": [REPO_A, REPO_B], "remaining": []}
        validate("report", {**good_report(), "command_results": [done]})
        self.report(FOLDER, command_results=[done])
        self.assertNotIn("commands", self.report(FOLDER))
        kept = [json.loads(row["details_json"]) for row in self.rows(RESULT)]
        self.assertEqual(1, len(kept))
        self.assertEqual(([REPO_A, REPO_B], []), (kept[0]["forgotten"], kept[0]["remaining"]))
        self.report(FOLDER, command_results=[{**done, "forgotten": [], "remaining": ["other"]}])
        self.assertEqual(1, len(self.rows(RESULT)), "a repeat writes no second row and the first answer stands")

    def test_the_result_is_matched_on_command_and_command_id_with_a_release_pending_at_once(self) -> None:
        release = self.must("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID})["result"]["command_id"]
        forget = self.ask(None)["command_id"]
        self.assertGreaterEqual(release, RELEASE_ID_BASE)
        self.assertGreaterEqual(forget, ID_BASE)
        self.assertNotEqual(release, forget)
        sent = {item["command"] for item in self.report(FOLDER)["commands"]}
        self.assertEqual({COMMAND, RELEASE_COMMAND}, sent)
        # a result with the other command's name, or the wrong id, matches nothing
        self.report(FOLDER, command_results=[{"command_id": forget, "command": RELEASE_COMMAND, "outcome": "forgotten", "detail": "x", "forgotten": [], "remaining": []},
                                              {"command_id": forget + 1, "command": COMMAND, "outcome": "forgotten", "detail": "x", "forgotten": [], "remaining": []},
                                              {"command_id": forget, "outcome": "forgotten", "detail": "x", "forgotten": [], "remaining": []}])
        self.assertEqual([], self.rows(RESULT))
        self.assertFalse(is_release_result({"command": COMMAND, "command_id": forget}))
        self.assertFalse(is_release_result({"command_id": forget}), "a forget id is not in the release id range")
        # the release is answered; the forget stays pending, and the other way round
        self.report(FOLDER, command_results=[{"command_id": release, "command": RELEASE_COMMAND, "outcome": "released", "detail": "ok", "job_id": "job-7f3a", "released_at": 1795600420}])
        self.assertEqual({COMMAND}, {item["command"] for item in self.report(FOLDER)["commands"]})
        self.report(FOLDER, command_results=[{"command_id": forget, "command": COMMAND, "outcome": "refused", "detail": "busy"}])
        self.assertNotIn("commands", self.report(FOLDER))
        self.assertEqual("refused", json.loads(self.rows(RESULT)[0]["details_json"])["outcome"])

    def test_a_non_administrator_and_a_bad_list_are_refused_and_nothing_is_written(self) -> None:
        self.ship(REPO_A, "a" * 40, "job-a")
        self.assertEqual(403, self.preview("team-phone", "admin.machines.forget_projects", MACHINE, {"repository_ids": None})[0])
        for bad in ([], [""], "all", [1], ["a b"]):
            with self.subTest(bad=bad):
                status, body = self.preview("alex-phone", "admin.machines.forget_projects", MACHINE, {"repository_ids": bad})
                self.assertEqual(400, status, body)
                self.assertIn("repository ids", body["message"])
        self.assertEqual([], self.rows(REQUESTED))
        self.assertEqual([(REPO_A, "a" * 40)], self.bases())

    def test_the_machine_page_shows_the_button_and_the_last_reported_list(self) -> None:
        js = (Path(cli.__file__).parent / "templates" / "admin.js").read_text(encoding="utf-8")
        self.assertIn("Forget project copies on this machine", js)
        self.assertIn("intent:'admin.machines.forget_projects'", js)
        card = self.overview("alex-phone")[1]["machines"]["machines"][0]
        self.assertEqual({"last_report": None, "requests": [], "reported_now": None}, card["project_copies"])
        made = self.ask([REPO_A])
        card = self.overview("alex-phone")[1]["machines"]["machines"][0]["project_copies"]
        self.assertEqual(("sent", [REPO_A]), (card["requests"][0]["state"], card["requests"][0]["repository_ids"]))
        self.report(FOLDER)      # (the answer carries the command; only then is a result kept, S6)
        self.report(FOLDER, command_results=[{"command_id": made["command_id"], "command": COMMAND, "outcome": "forgotten", "detail": "deleted", "forgotten": [REPO_A], "remaining": [REPO_B]}])
        card = self.overview("alex-phone")[1]["machines"]["machines"][0]["project_copies"]
        self.assertEqual(([REPO_A], [REPO_B]), (card["last_report"]["forgotten"], card["last_report"]["remaining"]))
        self.assertEqual("forgotten", card["requests"][0]["state"])

    def test_removing_a_repository_from_a_machine_asks_it_to_forget_that_project(self) -> None:
        self.ship(REPO_A, "a" * 40, "job-a")
        self.controller.enrollment.access.remove(__import__("forgecommand.access_fence", fromlist=["AccessCause"]).AccessCause.REPOSITORY_REMOVED, MACHINE, [REPO_A], actor="alex", reason="t")
        rows = self.rows(REQUESTED)
        self.assertEqual(1, len(rows))
        self.assertEqual([REPO_A], json.loads(rows[0]["details_json"])["repository_ids"])
        self.assertEqual("controller", rows[0]["actor"])
        self.assertEqual([COMMAND], [item["command"] for item in self.report(FOLDER)["commands"]])


class ResultSettlingTests(ForgetWorld):
    """S6 (A5/C3): delivery is durable and required; an answer that does not settle the request leaves it pending, so it is sent again."""

    def forget_wire(self, answer: dict) -> list:
        return [item for item in answer.get("commands", []) if item["command"] == COMMAND]

    def test_delivery_is_an_audit_row_written_once_and_kept_across_a_new_forgets_object(self) -> None:
        from forgecommand.project_forget import DELIVERED
        made = self.ask([REPO_A])
        self.assertEqual([], self.rows(DELIVERED))
        self.report(FOLDER)
        self.report(FOLDER)
        self.assertEqual([made["command_id"]], [json.loads(row["details_json"])["command_id"] for row in self.rows(DELIVERED)], "one row, however often it is carried")
        later = ProjectForgets(self.db, project_cache=self.cache)      # (a restart: nothing in memory)
        self.assertEqual([], later.pending_for(MACHINE, fresh_only=True), "a wait for work does not carry it again")
        later.accept_results(MACHINE, [{"command_id": made["command_id"], "command": COMMAND, "outcome": "forgotten", "detail": "x", "forgotten": [REPO_A], "remaining": []}])
        self.assertEqual(1, len(self.rows(RESULT)))

    def test_a_failed_answer_naming_what_is_held_is_kept_once_and_the_request_is_sent_again_until_it_is_forgotten(self) -> None:
        made = self.ask([REPO_A, REPO_B])
        self.report(FOLDER)
        failed = {"command_id": made["command_id"], "command": COMMAND, "outcome": "failed", "detail": "not complete: send again", "forgotten": [REPO_B], "remaining": [REPO_A]}
        self.assertEqual(1, len(self.forget_wire(self.report(FOLDER, command_results=[failed]))), "still pending: sent again")
        self.report(FOLDER, command_results=[failed])
        self.assertEqual(["failed"], [json.loads(row["details_json"])["outcome"] for row in self.rows(RESULT)], "kept once, for the machine page")
        self.assertEqual("retrying", self.forgets.recent(MACHINE)[0]["state"])
        self.report(FOLDER, command_results=[{**failed, "outcome": "forgotten", "forgotten": [REPO_A], "remaining": []}])
        self.assertEqual([], self.forget_wire(self.report(FOLDER)), "the forgotten answer settles it")
        self.assertEqual(["failed", "forgotten"], [json.loads(row["details_json"])["outcome"] for row in self.rows(RESULT)])
        self.assertEqual("forgotten", self.forgets.recent(MACHINE)[0]["state"])

    def test_a_forgotten_answer_for_every_repository_that_still_holds_one_is_not_kept(self) -> None:
        made = self.ask(None)
        self.report(FOLDER)
        self.report(FOLDER, command_results=[{"command_id": made["command_id"], "command": COMMAND, "outcome": "forgotten", "detail": "x", "forgotten": [], "remaining": [REPO_B]}])
        self.assertEqual([], self.rows(RESULT))
        self.assertEqual(1, len(self.forget_wire(self.report(FOLDER))))


class StateWordsTests(ForgetWorld):
    """W3-R2b: the machine card's request state, read through the admin overview (the page's data)."""

    def requests(self) -> list:
        return self.overview("alex-phone")[1]["machines"]["machines"][0]["project_copies"]["requests"]

    def test_a_busy_answer_that_is_kept_shows_retrying_with_what_is_held_not_failed(self) -> None:
        made = self.ask([REPO_A, REPO_B])
        self.report(FOLDER)
        self.report(FOLDER, command_results=[{"command_id": made["command_id"], "command": COMMAND, "outcome": "failed", "detail": "busy: send again", "forgotten": [], "remaining": [REPO_A]}])
        shown = self.requests()[0]
        self.assertEqual(("retrying", [REPO_A]), (shown["state"], shown["remaining"]))
        self.report(FOLDER, command_results=[{"command_id": made["command_id"], "command": COMMAND, "outcome": "failed", "detail": "gave up", "forgotten": [], "remaining": []}])
        self.assertEqual("failed", self.requests()[0]["state"], "a failed answer that holds nothing is settled: it stays failed")

    def test_a_machine_that_does_not_speak_w3_shows_waiting_and_a_w3_machine_shows_sent_and_when_delivered(self) -> None:
        self.ask([REPO_A])
        self.cache.speaks_w3 = lambda _machine_id: False
        self.assertEqual(("waiting", False), (self.requests()[0]["state"], self.requests()[0]["delivered"]))
        self.cache.speaks_w3 = lambda _machine_id: True
        self.assertEqual(("sent", False), (self.requests()[0]["state"], self.requests()[0]["delivered"]), "a W3 machine not yet carried the request: not delivered yet")
        self.report(FOLDER)
        self.assertEqual(("sent", True), (self.requests()[0]["state"], self.requests()[0]["delivered"]))


class NegotiationTests(ForgetWorld):
    """C9 (S5): W3 is negotiated explicitly; only a machine whose fresh inventory is version 2 is sent forget_projects or staged a full bundle above 512 MiB."""

    def setUp(self) -> None:
        super().setUp()
        del self.cache.speaks_w3      # (the real judgement: the machine's fresh inventory)

    def tls(self) -> dict:
        return {"machine_id": MACHINE, "transport": "tls", "kind": "WORKER", "job_id": None, "state": "APPROVED"}

    def test_the_offer_lists_both_versions_and_only_a_version_2_inventory_speaks_w3(self) -> None:
        self.assertEqual([1, 2], self.cache.capability(self.tls())["versions"])
        self.assertFalse(self.cache.speaks_w3(MACHINE), "no inventory: no cache, no W3")
        self.cache.remember_inventory(self.tls(), {**self.inventory(REPO_A), "version": 1})
        self.assertFalse(self.cache.speaks_w3(MACHINE), "a pre-W3 cache worker")
        self.cache.remember_inventory(self.tls(), {**self.inventory(REPO_A), "version": 2})
        self.assertTrue(self.cache.speaks_w3(MACHINE))
        with self.assertRaises(ProtocolError):
            validate("projectCacheInventory", {**self.inventory(), "version": 3})

    def test_forget_projects_goes_only_to_a_machine_that_advertised_w3(self) -> None:
        made = self.ask([REPO_A])
        self.assertNotIn("commands", self.report(FOLDER, project_cache={**self.inventory(), "version": 1}))
        self.assertNotIn("commands", self.report(FOLDER), "kept pending while the machine is pre-W3 (the last inventory said 1)")
        self.report(FOLDER, project_cache={**self.inventory(), "version": 2})
        wire = self.report(FOLDER, project_cache={**self.inventory(), "version": 2})["commands"]
        self.assertEqual([made["command_id"]], [item["command_id"] for item in wire if item["command"] == COMMAND])


class SchemaTests(unittest.TestCase):
    def test_the_result_shape_is_additive_and_checked(self) -> None:
        ok = {"command_id": ID_BASE + 3, "command": COMMAND, "outcome": "forgotten", "detail": "x", "forgotten": ["a"], "remaining": []}
        validate("report", {**good_report(), "command_results": [ok]})
        for broken in ({**ok, "remaining": "none"}, {**ok, "forgotten": ["x"] * 65}, {**ok, "outcome": "deleted"}):
            with self.subTest(broken=broken), self.assertRaises(ProtocolError):
                validate("report", {**good_report(), "command_results": [broken]})
        validate("forgetProjectsCommand", {"command_id": ID_BASE + 1, "command": COMMAND, "params": {"repository_ids": None}})
        validate("forgetProjectsCommand", {"command_id": ID_BASE + 1, "command": COMMAND, "params": {"repository_ids": ["a"]}})
        with self.assertRaises(ProtocolError):
            validate("forgetProjectsCommand", {"command_id": 1, "command": "forget", "params": {}})


class CliTests(unittest.TestCase):
    def run_cli(self, *argv: str) -> tuple[int, str, list]:
        out, calls = io.StringIO(), []

        def submit(service, state_dir, intent, target, params, **kw):  # noqa: ANN001
            calls.append((intent, target, params))
            return {"command_id": ID_BASE + 1, "machine_id": target}

        with mock.patch.dict("os.environ", {}, clear=False) as environment, mock.patch.object(cli, "_workstation_controller", return_value=(object(), Path("."), object())), mock.patch.object(cli, "_controller_intents", return_value=(object(), Path("."))), \
                mock.patch.object(cli, "_submit_local", side_effect=submit), contextlib.redirect_stdout(out):
            environment.pop("FORGECOMMAND_OUTPUT", None)
            code = cli.main(list(argv))
        return code, out.getvalue(), calls

    def test_all_and_listed_repositories_in_plain_words(self) -> None:
        code, text, calls = self.run_cli("machines", "forget-projects", "work-1", "--all")
        self.assertEqual(0, code, text)
        self.assertEqual([("admin.machines.forget_projects", "work-1", {"repository_ids": None})], calls)
        self.assertIn("Asked work-1 to forget every project copy.", text)
        self.assertIn("sent in full", text)
        code, text, calls = self.run_cli("machine", "forget-projects", "work-1", "--repository", "repo-b", "--repository", "repo-a")
        self.assertEqual([("admin.machines.forget_projects", "work-1", {"repository_ids": ["repo-a", "repo-b"]})], calls)
        self.assertIn("project copies of repo-a, repo-b", text)

    def test_help_has_a_usage_example_and_one_of_all_or_repository_is_required(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["machines", "forget-projects", "--help"])
        self.assertIn("forgecommand machines forget-projects workstation-2 --all", out.getvalue())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main(["machines", "forget-projects", "work-1"])


if __name__ == "__main__":
    unittest.main()
