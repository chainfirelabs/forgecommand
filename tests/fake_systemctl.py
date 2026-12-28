#!/usr/bin/env python3
"""A ``systemctl`` for tests: it records its exact arguments and the names of its environment variables, and on ``restart -- UNIT`` it gives the unit a new main process (what a real restart
does).  The state file and the log are named by the first two lines of ``fake-systemctl.json`` next to this file's copy; ``<state>.fails`` makes every call fail with an access error.

Usage (written by the test): a copy of this file is placed next to ``fake-systemctl.json`` as ``systemctl``.
"""
import json
import os
import sys
import time

here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "fake-systemctl.json"), encoding="utf-8") as handle:
    config = json.load(handle)
with open(config["log"], "a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": sys.argv[1:], "env": sorted(os.environ)}) + "\n")
if config.get("delay"):
    time.sleep(float(config["delay"]))
if os.path.exists(config["state"] + ".fails"):
    sys.stderr.write("Access denied")
    sys.exit(1)
args = [item for item in sys.argv[1:] if item != "--user"]
if args[:3] == ["--no-ask-password", "restart", "--"]:
    unit = args[3]
    with open(config["state"], encoding="utf-8") as handle:
        state = json.load(handle)
    old = (state.get(unit) or {}).get("main_pid") or 1000
    state[unit] = {"active": "active", "main_pid": old + 1, "since": time.strftime("%Y-%m-%dT%H:%M:%S")}
    with open(config["state"], "w", encoding="utf-8") as handle:
        json.dump(state, handle)
