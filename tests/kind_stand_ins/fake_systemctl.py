#!/usr/bin/env python3
"""A systemctl for a test host: ``show`` prints the unit state kept in unit-state.json (and the main process's real memory group) in the folder above this one (the worker runs it with a clean environment); nothing else is supported."""
import json
import os
import sys

args = [word for word in sys.argv[1:] if word not in ("--user", "--no-ask-password")]
with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "unit-state.json"), encoding="utf-8") as handle:
    state = json.load(handle)
if args[:1] == ["show"]:
    print("LoadState=loaded")
    for key in ("ActiveState", "MainPID", "ActiveEnterTimestamp", "NRestarts"):
        print(f"{key}={state[key]}")
    # The unit's memory group is the real one of its main process (the test process, which hosts the stand-in model server), read live like systemd reports it.
    try:
        with open(f"/proc/{int(state['MainPID'])}/cgroup", encoding="utf-8") as handle:
            group = next((line[3:].strip() for line in handle if line.startswith("0::")), "")
    except (OSError, ValueError):
        group = ""
    print(f"ControlGroup={group}")
    sys.exit(0)
sys.stderr.write("only show is supported\n")
sys.exit(1)
