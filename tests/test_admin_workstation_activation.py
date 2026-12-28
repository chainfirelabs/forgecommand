"""R22-ADMIN-TRUTH: the activation commands the Admin Fleet card shows "At the workstation" run as a sequence.

The commands are read from the real admin.js (under node), the placeholders are filled in as the words under them say, and each command is run through the command line
of this source tree against a scratch controller.  Standard output is redirected to a real file where the command line says ``> file``, with the JSON switch of the test
package taken out of the environment, so a command that only works because the tests ask for JSON fails here.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import re
import shlex
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli
from forgecommand import fleet_requalify as fr
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, payload_sha256
from tests import fast_fixtures
from tests.test_admin_pages import run_node
from tests.test_fleet_admin_card import FLEET, NODE
from tests.test_fleet_versions import CliWorld
from tests.test_postm2_p10_06 import JOB, RetryWorld
from tests.test_qualified_dispatch import iso

ACTOR = "operator-one"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def shown(case: unittest.TestCase) -> dict:
    """The commands and words of both "At the workstation" blocks: the one in the notice of a failed requalification and the card's own list."""
    job ="const job={job_id:'rj-0123456789abcdef',state:'FAILED',state_words:'x',active:false,fleet_id:'fleet-one',finished_at:'2026-11-17T08:00:00Z',message:'It ended.'};"
    body = ("(async()=>{const out={};ALLOWED=[];" + job + "\nboot(ROUTES(RQ(NONE,job),FLEETBODY));await sleep(150);\n"
            "for(const [key,id] of [['notice','fleet-notice'],['help','fleet-help']]){out[key]={words:said_(id),codes:all(E(id),n=>n.tag==='code').map(n=>n.textContent)};}\n"
            "console.log(JSON.stringify(out));process.exit(0);})();")
    return run_node(case, NODE + FLEET + body, "admin.js")


def activation_steps(codes: list[str]) -> list[str]:
    """Plan, confirm, activate, in the order the page lists them."""
    wanted = ("forgecommand fleet plan-activate ", "forgecommand fleet confirm-activation ", "forgecommand fleet activate ")
    return [code for code in codes if code.startswith(wanted)]


class CommandLine:
    """Runs a shown command line as a shell would: the words after ``forgecommand``, with ``> file`` writing standard output to that file."""

    def run_shown(self, command: str) -> tuple[int, str, str]:
        words = shlex.split(command)
        self.assertEqual("forgecommand", words.pop(0), command)
        target = None
        if ">" in words:
            at = words.index(">")
            self.assertEqual(at + 2, len(words), command)
            target, words = words[at + 1], words[:at]
        environment = {key: value for key, value in os.environ.items() if key != cli.OUTPUT_ENVIRONMENT_VARIABLE}
        out, err = io.StringIO(), io.StringIO()
        folder = Path(self.temp.name)
        with patch.dict(os.environ, environment, clear=True), contextlib.chdir(folder), contextlib.redirect_stderr(err):
            if target is None:
                with contextlib.redirect_stdout(out):
                    status = cli.main(["--root", str(self.root), *words])
            else:
                with open(target, "w", encoding="utf-8") as handle, contextlib.redirect_stdout(handle):
                    status = cli.main(["--root", str(self.root), *words])
        return status, out.getvalue() if target is None else (folder / target).read_text(encoding="utf-8"), err.getvalue()

    def plan_digest(self) -> str:
        return json.loads((Path(self.temp.name) / "activation-plan.json").read_text(encoding="utf-8"))["plan_digest"]


def fill(command: str, **values: str) -> str:
    """Put the values where the placeholders are; a placeholder left over fails the test."""
    for name, value in values.items():
        command = command.replace("<" + name.replace("_", " ") + ">", value)
    left = re.findall(r"<[a-z][a-z ]*>", command)
    if left:
        raise AssertionError(f"placeholders with no value {left} in {command}")
    return command


class ShownActivationTests(CommandLine, CliWorld):
    def seed(self, fleet_id: str, profile: str) -> None:
        fleet = copy.deepcopy(self.fleet_payload())
        fleet["object_id"] = fleet_id
        fleet["payload"].update(fleet_id=fleet_id, deployment_profile_id=profile)
        fleet["payload"]["activation_policy"]["confirmation_required"] = True
        fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        manifest = self.controller.contract_ledger.append_fleet(FleetManifest.from_object(fleet), actor=ACTOR, reason="fixture")
        record = copy.deepcopy(self.record(manifest.digest, qid="qualification-" + fleet_id).envelope.payload)
        record["deployment_profile_id"] = profile
        body = {"schema_version": "1.0", "object_id": "qualification-" + fleet_id, "payload": record, "payload_sha256": payload_sha256(record)}
        self.controller.append_qualification_record(QualificationRecord.from_object(body), actor=ACTOR, reason="fixture")

    def follow(self, steps: list[str], fleet_id: str, ids: dict[str, str], event: str) -> None:
        """Do what the page says: plan with one id first; when the note names more types, plan again with one --confirm-id for each; confirm each id; activate the digest in the file."""
        plan_step, confirm_step, activate_step = steps
        types = list(ids)
        first = fill(plan_step, fleet_id=fleet_id, confirmation_id=ids[types[0]])
        status, saved, note = self.run_shown(first)
        self.assertEqual(0, status, saved + note)
        named = re.search(r"needs \d+ confirmation\(s\)[^:]*: ([A-Z_, ]+)\.", note)
        self.assertIsNotNone(named, note)
        self.assertEqual(sorted(types), [word.strip() for word in named.group(1).split(",")])
        if len(types) > 1:
            extra = "".join(f" --confirm-id {ids[kind]}" for kind in types[1:])
            status, saved, note = self.run_shown(first.replace(" --json", extra + " --json"))
            self.assertEqual(0, status, saved + note)
        self.assertEqual(fleet_id, json.loads(saved)["fleet_id"])
        for kind in types:
            status, said, error = self.run_shown(fill(confirm_step, confirmation_id=ids[kind], type=kind, time=iso(self.now + timedelta(days=1)), your_name=ACTOR, why="reviewed"))
            self.assertEqual(0, status, said + error)
        activate = fill(activate_step, event_id=event, plan_digest=self.plan_digest(), your_name=ACTOR, why="reviewed")
        status, said, error = self.run_shown(activate)
        self.assertEqual(0, status, said + error)
        status, state, _ = self.cli("fleet", "status", "--fleet-id", fleet_id)
        self.assertEqual((0, "ACTIVE"), (status, state["activation"]))

    def test_the_three_steps_of_both_blocks_activate_a_fleet(self) -> None:
        page = shown(self)
        self.seed("fleet-one", "profile-one")
        for number, key in enumerate(("notice", "help")):
            with self.subTest(block=key):
                steps = activation_steps(page[key]["codes"])
                self.assertEqual(3, len(steps), page[key]["codes"])
                self.follow(steps, "fleet-one", {"FLEET_ACTIVATION": f"confirm-{number}"}, f"activation-{number}")

    def test_a_plan_that_needs_a_second_type_is_planned_again_and_each_id_confirmed(self) -> None:
        page = shown(self)
        steps = activation_steps(page["help"]["codes"])
        self.assertEqual(3, len(steps), page["help"]["codes"])
        self.seed("fleet-one", "profile-one")
        self.follow(steps, "fleet-one", {"FLEET_ACTIVATION": "confirm-first"}, "activation-first")
        self.seed("fleet-two", "profile-two")
        self.follow(steps, "fleet-two", {"FLEET_ACTIVATION": "confirm-second", "PROFILE_CHANGE": "confirm-profile"}, "activation-second")

    def test_a_refused_plan_leaves_the_reason_in_the_file_and_a_stale_plan_says_so(self) -> None:
        page = shown(self)
        plan_step, confirm_step, activate_step = activation_steps(page["help"]["codes"])
        self.assertIn("activation-plan.json holds the reason", page["help"]["words"])
        self.assertIn("plan is stale", page["help"]["words"])
        status, saved, _ = self.run_shown(fill(plan_step, fleet_id="fleet-missing", confirmation_id="confirm-none"))
        self.assertNotEqual(0, status)
        self.assertIn("error", json.loads(saved))
        self.seed("fleet-one", "profile-one")
        self.follow([plan_step, confirm_step, activate_step], "fleet-one", {"FLEET_ACTIVATION": "confirm-a"}, "activation-a")
        status, said, error = self.run_shown(fill(activate_step, event_id="activation-b", plan_digest=self.plan_digest(), your_name=ACTOR, why="again"))
        self.assertNotEqual(0, status)
        self.assertIn("plan is stale", said + error)

    def test_without_the_confirmation_or_the_digest_nothing_is_activated(self) -> None:
        """No confirmation was weakened: the shown activate step is refused before step 2, and with a wrong digest after it."""
        page = shown(self)
        plan_step, confirm_step, activate_step = activation_steps(page["help"]["codes"])
        self.seed("fleet-one", "profile-one")
        self.assertEqual(0, self.run_shown(fill(plan_step, fleet_id="fleet-one", confirmation_id="confirm-x"))[0])
        status, said, error = self.run_shown(fill(activate_step, event_id="activation-x", plan_digest=self.plan_digest(), your_name=ACTOR, why="early"))
        self.assertNotEqual(0, status)
        self.assertIn("confirmation evidence is missing", said + error)
        self.assertEqual(0, self.run_shown(fill(confirm_step, confirmation_id="confirm-x", type="FLEET_ACTIVATION", time=iso(self.now + timedelta(days=1)), your_name=ACTOR, why="reviewed"))[0])
        status, said, error = self.run_shown(fill(activate_step, event_id="activation-x", plan_digest="0" * 64, your_name=ACTOR, why="wrong"))
        self.assertNotEqual(0, status)
        self.assertIn("does not match plan digest", said + error)
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM fleet_activation_events")))


class BlockedRetryCommandsTests(CommandLine, RetryWorld):
    def test_the_commands_of_a_blocked_retry_run_in_order(self) -> None:
        """The preview of "Try the activation again" that needs a workstation confirmation lists its own commands; they run as printed."""
        self.configure_pane_transport_on_disk()
        self.insert_job()
        before = self.head_event()
        original = self.controller.fleet_required_confirmation_types
        self.controller.fleet_required_confirmation_types = lambda plan: ["FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY"]
        try:
            blocked = self.preview()["preview"]["blocked"]
        finally:
            self.controller.fleet_required_confirmation_types = original
        commands = re.findall(r"`(forgecommand [^`]*)`", blocked)
        self.assertEqual(4, len(commands), blocked)
        for command in commands:
            status, said, error = self.run_shown(command)
            self.assertEqual(0, status, command + "\n" + said + error)
        self.assertNotEqual(before, self.head_event())
        self.assertTrue(self.head_event().startswith("activate-" + fr.FleetRequalifier._retry_run_id(JOB, before)))  # noqa: SLF001 - the retry's own event id rule


if __name__ == "__main__":
    unittest.main()
