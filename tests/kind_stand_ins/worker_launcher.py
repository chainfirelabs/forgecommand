#!/usr/bin/env python3
"""Runs the real worker on a test host with only these seams (no product code changes): the services list, the systemctl directory and the /proc counters point into a
scratch folder (a non-root user cannot own /etc), and the report interval is shortened.  The folder is named by FC_KIND_HOST_ROOT.  Arguments are the worker's own."""
import os
import sys
from pathlib import Path

from forgecommand.worker import main as worker_main
from forgecommand.worker import runner, selftest, services

HOST = Path(os.environ["FC_KIND_HOST_ROOT"])
services.SYSTEMCTL_DIRECTORIES = (str(HOST / "bin"),)
worker_main.load_services = lambda path=None, **kw: services.load_services(HOST / "etc" / "services.json", owner_uid=os.getuid(), anchor=HOST)
selftest.telemetry.__kwdefaults__.update(boot_id_path=HOST / "proc" / "boot_id", vmstat_path=HOST / "proc" / "vmstat", meminfo_path=HOST / "proc" / "meminfo")
runner.REPORT_INTERVAL_SECONDS = int(os.environ.get("FC_KIND_REPORT_SECONDS", "15"))
sys.exit(worker_main.main(sys.argv[1:]))
