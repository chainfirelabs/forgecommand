"""The program a test's ``authorized_keys`` line forces: the real worker (``forgecommand-worker ... stdio``), with the slow self-test probes skipped, the loops quickened, and - when the test says
so - a restart runner built from a test services file, a fake ``systemctl`` and a fake unit-state file.  It is a test aid: the product's command is ``forgecommand-worker``.

Usage: ``python ssh_forced_command.py [--test-config FILE] --root ROOT stdio``
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

SOURCE = str(Path(__file__).resolve().parents[1] / "src")
sys.path.insert(0, SOURCE)
os.environ["PYTHONPATH"] = SOURCE

from forgecommand.worker import main as worker_main, runner, selftest, services  # noqa: E402

arguments = sys.argv[1:]
configuration: dict = {}
if arguments[:1] == ["--test-config"]:
    configuration = json.loads(Path(arguments[1]).read_text(encoding="utf-8"))
    arguments = arguments[2:]

_real_self_test = selftest.run_self_test
runner.run_self_test = lambda config, quick=False: _real_self_test(config, quick=True)
runner.POLL_WAIT_SECONDS = int(configuration.get("poll_wait", 2))
runner.HEARTBEAT_SECONDS = int(configuration.get("heartbeat", 1))

if configuration.get("services_file"):
    def fake_services(config):
        entries = services.load_services(configuration["services_file"], owner_uid=os.getuid(), anchor=configuration["anchor"])
        if not entries:
            return None

        def reader(entry):
            with open(configuration["state_file"], encoding="utf-8") as handle:
                return json.load(handle).get(entry.unit, {"active": "inactive", "main_pid": None, "since": None})

        return services.ServiceRunner(entries, config.root / "service-restarts.json", systemctl=configuration["systemctl"], reader=reader, probe=lambda endpoint: True,
                                      settle_seconds=15.0, sleep=lambda seconds: time.sleep(0.2))

    worker_main.worker_services = fake_services

sys.exit(worker_main.main(arguments))
