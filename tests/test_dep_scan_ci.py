"""R13-DEP-SCAN-CI: the scheduled vulnerability scan, the shared tool-pin file and the scanner's own tracking.

No network and no real scanner: scripts/ci/scan.py is fed scanner output written by hand in the shape the pinned scanner (Grype)
prints with ``-o json``, and a fake scanner object stands in for the download.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import io
import json
import re
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN_PATH = ROOT / "scripts" / "ci" / "scan.py"
PINS_PATH = ROOT / "scripts" / "ci" / "tool-pins.json"
ACCEPTED_PATH = ROOT / "scripts" / "ci" / "accepted-risks.json"
GITLAB_CI = ROOT / ".gitlab-ci.yml"
GATE = ROOT / "scripts" / "ci" / "gate.sh"

TODAY = date(2026, 12, 1)


def load_scan():
    spec = importlib.util.spec_from_file_location("fc_ci_scan", SCAN_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["fc_ci_scan"] = module
    spec.loader.exec_module(module)
    return module


def match(vuln: str, package: str, severity: str, *, state: str = "fixed", fixed_on: date | None = None,
          version: str = "1.0", path: str = "runtime-requirements.txt") -> dict:
    fix: dict = {"versions": [], "state": state}
    if state == "fixed":
        fix["versions"] = ["2.0"]
        if fixed_on is not None:
            fix["available"] = [{"version": "2.0", "date": fixed_on.isoformat(), "kind": "advisory"}]
    return {
        "vulnerability": {"id": vuln, "severity": severity, "fix": fix},
        "artifact": {"name": package, "version": version, "type": "python", "locations": [{"path": f"/work/{path}"}]},
    }


def document(matches: list[dict], *, built: str = "2026-12-01T06:28:10Z") -> dict:
    return {"matches": matches, "descriptor": {"name": "grype", "version": "0.0.0", "db": {"status": {"built": built, "valid": True}}}}


def days_ago(count: int) -> date:
    return TODAY - timedelta(days=count)


def pins(*, released: date = TODAY - timedelta(days=10), max_age: int = 60, tool: str = "grype", version: str = "v0.9.9") -> dict:
    sha = "a" * 64
    entry = {"version": version, "url": f"https://example.invalid/{tool}.tar.gz", "sha256": sha,
             "checksums_url": "https://example.invalid/checksums.txt", "released": released.isoformat(), "max_age_days": max_age}
    return {"schema": 1, "tools": {tool: entry}}


class FakeScanner:
    """Stands in for the pinned scanner: answers each scan with a prepared document."""

    def __init__(self, locks: dict, image: dict | None = None) -> None:
        self.locks = locks
        self.image = image
        self.targets: list[str] = []

    def scan(self, target: str) -> dict:
        self.targets.append(target)
        return self.locks if target.startswith("dir:") else (self.image or document([]))


class ScanRun:
    """One run of scan.py in a scratch folder; keeps the exit code, the report files and what was printed."""

    def __init__(self, test: unittest.TestCase, doc: dict, *, pin: dict | None = None, accepted: list | None = None,
                 image_doc: dict | None = None, image: str | None = None, advisories=None, release: bool = False) -> None:
        self.scan = load_scan()
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        pin_file = self.out / "pins.json"
        pin_file.write_text(json.dumps(pin or pins()), encoding="utf-8")
        accepted_file = self.out / "accepted.json"
        accepted_file.write_text(json.dumps({"schema": 1, "accepted": accepted or []}), encoding="utf-8")
        self.fake = FakeScanner(doc, image_doc)
        argv = ["--pins", str(pin_file), "--accepted", str(accepted_file), "--out", str(self.out)]
        if image:
            argv += ["--image", image]
        if release:
            argv.append("--release")
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.code = self.scan.run(argv, scanner_factory=lambda _pin, _work: self.fake, advisories=advisories or (lambda _name: []), today=TODAY)
        self.printed = stdout.getvalue() + stderr.getvalue()

    @property
    def report(self) -> dict:
        return json.loads((self.out / "scan-report.json").read_text(encoding="utf-8"))

    @property
    def text(self) -> str:
        return (self.out / "scan-report.md").read_text(encoding="utf-8")


class ResponseTargetTests(unittest.TestCase):
    def run_one(self, severity: str, age: int, **kw) -> ScanRun:
        return ScanRun(self, document([match("CVE-1", "libx", severity, fixed_on=days_ago(age), **kw)]))

    def test_a_clean_scan_passes_and_writes_both_reports(self) -> None:
        run = ScanRun(self, document([]))
        self.assertEqual(0, run.code)
        self.assertEqual(0, run.report["exit_code"])
        self.assertTrue((run.out / "scan-report.md").is_file())

    def test_the_report_names_the_scanner_its_pin_age_and_the_database_age(self) -> None:
        run = ScanRun(self, document([], built="2026-11-30T06:00:00Z"))
        self.assertIn("grype", run.text)
        self.assertIn("v0.9.9", run.text)
        self.assertIn("pin age 10 days", run.text)
        self.assertIn("database age 1 day", run.text)
        self.assertEqual(10, run.report["scanner"]["pin_age_days"])
        self.assertEqual(1, run.report["database"]["age_days"])

    def test_a_fixable_high_older_than_14_days_fails(self) -> None:
        run = self.run_one("High", 15)
        self.assertEqual(1, run.code, run.printed)
        self.assertIn("CVE-1", run.text)

    def test_a_fixable_high_younger_than_14_days_only_warns(self) -> None:
        run = self.run_one("High", 13)
        self.assertEqual(0, run.code, run.printed)
        self.assertIn("CVE-1", run.text)
        self.assertEqual(1, len(run.report["warnings"]))

    def test_a_fixable_critical_has_three_days(self) -> None:
        self.assertEqual(1, self.run_one("Critical", 4).code)
        self.assertEqual(0, self.run_one("Critical", 2).code)

    def test_a_fixable_medium_has_45_days(self) -> None:
        self.assertEqual(1, self.run_one("Medium", 46).code)
        self.assertEqual(0, self.run_one("Medium", 44).code)

    def test_an_unfixable_finding_warns_whatever_its_age(self) -> None:
        for state in ("not-fixed", "wont-fix"):
            run = ScanRun(self, document([match("CVE-2", "libx", "Critical", state=state)]))
            self.assertEqual(0, run.code, run.printed)
            self.assertIn("no fix", run.text)

    def test_low_findings_are_counted_and_never_fail(self) -> None:
        run = self.run_one("Low", 400)
        self.assertEqual(0, run.code)
        self.assertEqual(1, run.report["findings"]["by_severity"]["low"])

    def test_a_fixable_finding_with_no_fix_date_is_treated_as_past_its_target(self) -> None:
        run = ScanRun(self, document([match("CVE-3", "libx", "High")]))
        self.assertEqual(1, run.code)
        self.assertIn("fix date unknown", run.text)

    def test_the_same_finding_seen_twice_counts_once(self) -> None:
        one = match("CVE-1", "libx", "High", fixed_on=days_ago(1))
        run = ScanRun(self, document([one, json.loads(json.dumps(one))]))
        self.assertEqual(1, run.report["findings"]["by_severity"]["high"])

    def test_an_image_scan_is_added_when_an_image_is_given(self) -> None:
        run = ScanRun(self, document([]), image="registry.example.invalid/app:1", image_doc=document([match("CVE-9", "libz", "Critical", fixed_on=days_ago(30), path="x")]))
        self.assertEqual(1, run.code)
        self.assertEqual(["registry.example.invalid/app:1"], [t for t in run.fake.targets if not t.startswith("dir:")])
        self.assertIn("image", run.text)

    def test_without_an_image_the_report_says_so(self) -> None:
        run = ScanRun(self, document([]))
        self.assertEqual(1, len(run.fake.targets))
        self.assertIn("image: not scanned", run.text)


class AcceptedRiskTests(unittest.TestCase):
    def accept(self, expires: date, **kw) -> dict:
        entry = {"id": "CVE-1", "package": "libx", "reason": "not reachable", "accepted_by": "release owner", "expires": expires.isoformat()}
        entry.update(kw)
        return entry

    def doc(self) -> dict:
        return document([match("CVE-1", "libx", "High", fixed_on=days_ago(60))])

    def test_an_accepted_risk_suppresses_the_finding_until_it_expires(self) -> None:
        run = ScanRun(self, self.doc(), accepted=[self.accept(TODAY + timedelta(days=5))])
        self.assertEqual(0, run.code, run.printed)
        self.assertEqual(1, len(run.report["accepted"]))
        self.assertIn("not reachable", run.text)

    def test_an_acceptance_that_expires_today_still_holds_and_one_that_expired_yesterday_fails(self) -> None:
        self.assertEqual(0, ScanRun(self, self.doc(), accepted=[self.accept(TODAY)]).code)
        run = ScanRun(self, self.doc(), accepted=[self.accept(TODAY - timedelta(days=1))])
        self.assertEqual(1, run.code)
        self.assertIn("expired", run.text)

    def test_an_expired_acceptance_fails_even_when_the_finding_is_gone(self) -> None:
        run = ScanRun(self, document([]), accepted=[self.accept(TODAY - timedelta(days=2))])
        self.assertEqual(1, run.code)

    def test_an_acceptance_for_a_finding_no_longer_reported_warns_to_remove_it(self) -> None:
        run = ScanRun(self, document([]), accepted=[self.accept(TODAY + timedelta(days=30))])
        self.assertEqual(0, run.code, run.printed)
        self.assertIn("remove it", run.text)

    def test_an_acceptance_only_covers_its_own_package(self) -> None:
        run = ScanRun(self, self.doc(), accepted=[self.accept(TODAY + timedelta(days=5), package="liby")])
        self.assertEqual(1, run.code)

    def test_an_acceptance_missing_a_field_is_refused(self) -> None:
        bad = self.accept(TODAY + timedelta(days=5))
        del bad["reason"]
        run = ScanRun(self, self.doc(), accepted=[bad])
        self.assertEqual(2, run.code)
        self.assertIn("reason", run.printed)


def accept(vuln: str = "CVE-1", package: str = "libx", *, days: int = 30, **kw) -> dict:
    entry = {"id": vuln, "package": package, "reason": "not reachable", "accepted_by": "release owner",
             "expires": (TODAY + timedelta(days=days)).isoformat()}
    entry.update(kw)
    return entry


class ReleaseModeTests(unittest.TestCase):
    def test_a_fixed_finding_fails_a_release_without_an_entry_and_passes_with_a_live_one(self) -> None:
        doc = document([match("CVE-1", "libx", "Low", fixed_on=days_ago(400))])
        run = ScanRun(self, doc, release=True)
        self.assertEqual(1, run.code, run.printed)
        self.assertIn("a fix is available", run.text)
        for entry in (accept(), accept(approved=True)):
            run = ScanRun(self, doc, release=True, accepted=[entry])
            self.assertEqual(0, run.code, run.printed)
            self.assertEqual(1, len(run.report["accepted"]))

    def test_a_fixed_finding_inside_its_daily_target_passes_daily_but_fails_a_release(self) -> None:
        doc = document([match("CVE-1", "libx", "High", fixed_on=days_ago(2))])
        daily = ScanRun(self, doc)
        self.assertEqual(0, daily.code, daily.printed)
        self.assertEqual("daily", daily.report["mode"])
        release = ScanRun(self, doc, release=True)
        self.assertEqual(1, release.code, release.printed)
        self.assertEqual("release", release.report["mode"])
        self.assertIn("CVE-1 libx 1.0", release.text)

    def test_an_unfixed_critical_or_high_fails_a_release_without_an_entry(self) -> None:
        for severity in ("Critical", "High"):
            for state in ("not-fixed", "wont-fix", "unknown"):
                doc = document([match("CVE-2", "libx", severity, state=state)])
                self.assertEqual(0, ScanRun(self, doc).code, "daily mode keeps warning only")
                run = ScanRun(self, doc, release=True)
                self.assertEqual(1, run.code, (severity, state, run.printed))
                self.assertIn("no fix available", run.text)
                self.assertEqual(0, ScanRun(self, doc, release=True, accepted=[accept("CVE-2")]).code)

    def test_an_unfixed_medium_or_low_passes_a_release(self) -> None:
        doc = document([match("CVE-3", "libx", "Medium", state="not-fixed"), match("CVE-4", "libx", "Low", state="not-fixed")])
        run = ScanRun(self, doc, release=True)
        self.assertEqual(0, run.code, run.printed)
        self.assertEqual([], run.report["unfixed_critical_high"])

    def test_a_version_specific_entry_covers_only_that_version(self) -> None:
        doc = document([match("CVE-2", "libx", "High", state="not-fixed", version="1.0")])
        self.assertEqual(0, ScanRun(self, doc, release=True, accepted=[accept("CVE-2", version="1.0")]).code)
        other = ScanRun(self, doc, release=True, accepted=[accept("CVE-2", version="1.1")])
        self.assertEqual(1, other.code, other.printed)
        self.assertIn("remove it", other.text, "an entry for another version covers nothing")
        old = document([match("CVE-1", "libx", "High", fixed_on=days_ago(60), version="1.0")])
        self.assertEqual(1, ScanRun(self, old, accepted=[accept(version="0.9")]).code, "daily mode honours the version too")
        self.assertEqual(0, ScanRun(self, old, accepted=[accept(version="1.0")]).code)

    def test_an_entry_expiring_more_than_90_days_out_is_refused(self) -> None:
        doc = document([match("CVE-1", "libx", "High", fixed_on=days_ago(60))])
        self.assertEqual(0, ScanRun(self, doc, accepted=[accept(days=90)]).code)
        for release in (False, True):
            run = ScanRun(self, doc, accepted=[accept(days=91)], release=release)
            self.assertEqual(2, run.code, run.printed)
            self.assertIn("more than 90 days", run.printed)

    def test_a_draft_entry_accepts_nothing(self) -> None:
        unfixed = document([match("CVE-2", "libx", "Critical", state="not-fixed")])
        run = ScanRun(self, unfixed, release=True, accepted=[accept("CVE-2", approved=False)])
        self.assertEqual(1, run.code, run.printed)
        self.assertIn("draft awaiting operator approval", run.text)
        self.assertIn("draft awaiting operator approval", run.printed)
        self.assertEqual([], run.report["accepted"])
        fixed = ScanRun(self, document([match("CVE-1", "libx", "Low", fixed_on=days_ago(1))]), release=True, accepted=[accept(approved=False)])
        self.assertEqual(1, fixed.code)
        self.assertIn("draft awaiting operator approval", fixed.text)
        daily = ScanRun(self, document([match("CVE-1", "libx", "High", fixed_on=days_ago(60))]), accepted=[accept(approved=False)])
        self.assertEqual(1, daily.code, "a draft accepts nothing in daily mode either")
        self.assertIn("draft awaiting operator approval", daily.text)

    def test_approved_must_be_a_boolean(self) -> None:
        run = ScanRun(self, document([]), accepted=[accept(approved="no")])
        self.assertEqual(2, run.code)
        self.assertIn("approved", run.printed)

    def test_the_report_lists_every_unfixed_critical_and_high_with_its_acceptance(self) -> None:
        matches = [match(f"CVE-{n}", f"lib{n}", "High", state="not-fixed", version=f"{n}.0") for n in range(1, 21)]
        matches.append(match("CVE-99", "libz", "Critical", state="not-fixed"))
        matches.append(match("CVE-50", "libm", "Medium", state="not-fixed"))
        entries = [accept("CVE-1", "lib1", reason="parser never reached", days=40), accept("CVE-2", "lib2", approved=False)]
        for release in (False, True):
            run = ScanRun(self, document(matches), accepted=entries, release=release)
            section = run.text.split("## Unfixed Critical and High", 1)[1]
            lines = [line for line in section.splitlines() if line.startswith("- ")]
            self.assertEqual(21, len(lines), "never cut to LINES_SHOWN")
            self.assertIn(f"- CVE-1 lib1 1.0 (high, runtime.lock): accepted until {(TODAY + timedelta(days=40)).isoformat()} by release owner: parser never reached", lines)
            self.assertIn("- CVE-2 lib2 2.0 (high, runtime.lock): NOT accepted (its accepted risk is a draft awaiting operator approval)", lines)
            self.assertIn("- CVE-99 libz 1.0 (critical, runtime.lock): NOT accepted", lines)
            self.assertNotIn("CVE-50", section)
            listed = run.report["unfixed_critical_high"]
            self.assertEqual(21, len(listed))
            first = next(u for u in listed if u["id"] == "CVE-1")
            self.assertEqual((True, "parser never reached", "1.0"), (first["accepted"], first["reason"], first["version"]))
            self.assertFalse(next(u for u in listed if u["id"] == "CVE-2")["accepted"])
            self.assertIn(f"- Mode: {'release' if release else 'daily'}", run.text)
            self.assertEqual(1 if release else 0, run.code, run.printed)

    def test_a_base_package_lagging_behind_its_fix_fails_a_release(self) -> None:
        # an image base package installed at an older revision than the one that carries a fix published yesterday
        lag = {
            "vulnerability": {"id": "CVE-0000-0001", "severity": "Medium", "fix": {"state": "fixed", "versions": ["1.2-3"],
                              "available": [{"version": "1.2-3", "date": days_ago(1).isoformat(), "kind": "advisory"}]}},
            "artifact": {"name": "libbase", "version": "1.2-2", "type": "deb", "locations": [{"path": "/var/lib/dpkg/status"}]},
        }
        kw = {"image": "registry.example.invalid/app:1", "image_doc": document([lag])}
        daily = ScanRun(self, document([]), **kw)
        self.assertEqual(0, daily.code, daily.printed)
        release = ScanRun(self, document([]), release=True, **kw)
        self.assertNotEqual(0, release.code, release.printed)
        self.assertIn("CVE-0000-0001 libbase 1.2-2 (medium, image): a fix is available", release.text)

    def test_daily_mode_keeps_its_targets(self) -> None:
        self.assertEqual(0, ScanRun(self, document([match("CVE-1", "libx", "High", fixed_on=days_ago(14))])).code)
        self.assertEqual(1, ScanRun(self, document([match("CVE-1", "libx", "High", fixed_on=days_ago(15))])).code)
        self.assertEqual(0, ScanRun(self, document([match("CVE-1", "libx", "Low", fixed_on=days_ago(400))])).code)


class ScannerTrackingTests(unittest.TestCase):
    def test_a_scanner_pin_past_its_limit_fails_before_anything_is_trusted(self) -> None:
        run = ScanRun(self, document([]), pin=pins(released=TODAY - timedelta(days=61), max_age=60))
        self.assertEqual(2, run.code, run.printed)
        self.assertIn("older than its limit of 60 days", run.text)
        self.assertEqual([], run.fake.targets, "a scanner that is too old does not scan")

    def test_a_pin_at_the_limit_still_passes_and_one_at_80_percent_warns(self) -> None:
        run = ScanRun(self, document([]), pin=pins(released=TODAY - timedelta(days=60), max_age=60))
        self.assertEqual(0, run.code)
        self.assertTrue(any("80%" in w or "renew" in w for w in run.report["warnings"]), run.report["warnings"])
        young = ScanRun(self, document([]), pin=pins(released=TODAY - timedelta(days=47), max_age=60))
        self.assertEqual([], young.report["warnings"])

    def test_a_stale_database_fails_with_exit_2(self) -> None:
        run = ScanRun(self, document([], built="2026-11-27T06:00:00Z"))
        self.assertEqual(2, run.code, run.printed)
        self.assertIn("database", run.text)
        self.assertIn("3 days", run.text)

    def test_a_database_three_days_old_is_accepted(self) -> None:
        self.assertEqual(0, ScanRun(self, document([], built="2026-11-28T06:00:00Z")).code)

    def test_a_scan_that_reports_no_database_date_fails_instead_of_passing(self) -> None:
        doc = document([])
        del doc["descriptor"]
        self.assertEqual(2, ScanRun(self, doc).code)

    def test_a_scanner_named_in_its_own_advisory_feed_fails(self) -> None:
        feed = [{"ghsa_id": "GHSA-xxxx", "summary": "credential disclosure", "vulnerabilities": [{"vulnerable_version_range": ">= 0.9.0, <= 0.9.9", "patched_versions": "0.9.10"}]}]
        run = ScanRun(self, document([]), advisories=lambda _name: feed)
        self.assertEqual(2, run.code, run.printed)
        self.assertIn("GHSA-xxxx", run.text)

    def test_an_advisory_for_other_versions_or_withdrawn_does_not_fail(self) -> None:
        feed = [{"ghsa_id": "GHSA-old", "vulnerabilities": [{"vulnerable_version_range": ">= 0.1.0, < 0.9.0"}]},
                {"ghsa_id": "GHSA-gone", "withdrawn_at": "2026-01-01T00:00:00Z", "vulnerabilities": [{"vulnerable_version_range": "<= 1.0.0"}]}]
        self.assertEqual(0, ScanRun(self, document([]), advisories=lambda _name: feed).code)

    def test_an_unreachable_advisory_feed_warns_and_does_not_hide_it(self) -> None:
        run = ScanRun(self, document([]), advisories=lambda _name: None)
        self.assertEqual(0, run.code)
        self.assertIn("advisory feed", run.text)


class ScannerFailureTextTests(unittest.TestCase):
    def test_a_failed_scan_shows_the_scanners_own_error_text(self) -> None:
        # a stand-in scanner that, like the real one, explains a failure only when it is not run quietly
        scan = load_scan()
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fake-scanner"
            binary.write_text(
                "#!/bin/sh\n"
                'for a in "$@"; do [ "$a" = "-q" ] && exit 1; done\n'
                "echo 'unable to parse source: unknown scheme' >&2\n"
                "exit 1\n"
            )
            binary.chmod(0o755)
            scanner = scan.GrypeScanner(binary, Path(tmp))
            with self.assertRaises(scan.ScannerUnavailable) as caught:
                scanner.scan("example:image")
            self.assertIn("unable to parse source: unknown scheme", str(caught.exception))

    def test_a_failure_with_no_text_says_so(self) -> None:
        scan = load_scan()
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fake-scanner"
            binary.write_text("#!/bin/sh\nexit 3\n")
            binary.chmod(0o755)
            scanner = scan.GrypeScanner(binary, Path(tmp))
            with self.assertRaises(scan.ScannerUnavailable) as caught:
                scanner.scan("example:image")
            self.assertIn("printed no error text", str(caught.exception))


class DownloadTests(unittest.TestCase):
    def make_archive(self, directory: Path, payload: bytes) -> Path:
        member = directory / "grype"
        member.write_bytes(payload)
        archive = directory / "grype.tar.gz"
        with tarfile.open(archive, "w:gz") as handle:
            handle.add(member, arcname="grype")
        member.unlink()
        return archive

    def test_verify_refuses_a_file_that_does_not_match_the_pin(self) -> None:
        scan = load_scan()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.bin"
            path.write_bytes(b"hello")
            scan.verify_sha256(path, hashlib.sha256(b"hello").hexdigest())
            with self.assertRaises(scan.HashMismatch):
                scan.verify_sha256(path, "0" * 64)

    def fetch(self, archive_sha: str, published: str | None = None):
        scan = load_scan()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name) / "work"
        work.mkdir()
        source = self.make_archive(Path(tmp.name), b"#!/bin/sh\n")
        real_sha = hashlib.sha256(source.read_bytes()).hexdigest()
        pin = pins()["tools"]["grype"]
        pin["sha256"] = archive_sha or real_sha
        listing = f"{published or real_sha}  {Path(pin['url']).name}\n".encode()

        def download(url: str, dest: Path) -> None:
            dest.write_bytes(listing if url == pin["checksums_url"] else source.read_bytes())

        return scan, work, pin, download

    def test_a_hash_mismatch_refuses_before_anything_is_extracted(self) -> None:
        scan, work, pin, download = self.fetch("1" * 64)
        with self.assertRaises(scan.HashMismatch):
            scan.fetch_scanner("grype", pin, work, download=download)
        self.assertEqual([], [p.name for p in work.iterdir() if p.name == "grype"], "nothing was extracted")

    def test_a_pin_the_published_checksums_do_not_confirm_is_refused(self) -> None:
        scan, work, pin, download = self.fetch("", published="2" * 64)
        with self.assertRaises(scan.HashMismatch):
            scan.fetch_scanner("grype", pin, work, download=download)

    def test_a_matching_download_is_extracted_and_executable(self) -> None:
        scan, work, pin, download = self.fetch("")
        binary = scan.fetch_scanner("grype", pin, work, download=download)
        self.assertTrue(binary.is_file())
        self.assertTrue(binary.stat().st_mode & 0o100)


class ToolPinFileTests(unittest.TestCase):
    def test_the_pin_file_has_the_shared_shape(self) -> None:
        data = json.loads(PINS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(1, data["schema"])
        self.assertEqual({"helm", "grype"}, set(data["tools"]))
        for name, entry in data["tools"].items():
            self.assertEqual({"version", "url", "sha256", "checksums_url", "released", "max_age_days"}, set(entry), name)
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$", name)
            self.assertTrue(entry["url"].startswith("https://"), name)
            self.assertTrue(entry["checksums_url"].startswith("https://"), name)
            self.assertIn(entry["version"], entry["url"], name)
            self.assertIsInstance(entry["max_age_days"], int)
            date.fromisoformat(entry["released"])

    def test_the_accepted_risk_file_parses(self) -> None:
        data = json.loads(ACCEPTED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(1, data["schema"])
        required = {"id", "package", "reason", "accepted_by", "expires"}
        for entry in data["accepted"]:
            self.assertLessEqual(required, set(entry))
            self.assertLessEqual(set(entry), required | {"version", "approved"})
            date.fromisoformat(entry["expires"])

    def test_the_checked_in_accepted_risks_load_under_the_new_rules(self) -> None:
        # against the real date: an entry renewed for more than 90 days must fail here, in review
        entries = load_scan().load_accepted(ACCEPTED_PATH)
        self.assertTrue(entries)

    def test_the_approved_accepted_risks_are_complete_and_inside_the_limit(self) -> None:
        # a fixed reference date, so the check does not rot; the real-date check is the test above
        # the 130 drafts were approved by the operator on 2026-12-14 (ECO-D-520)
        reference = date(2026, 12, 14)
        entries = load_scan().load_accepted(ACCEPTED_PATH, reference)
        for entry in entries:
            self.assertTrue(entry["reason"].strip(), entry["id"])
            self.assertLessEqual(date.fromisoformat(entry["expires"]), reference + timedelta(days=90), entry["id"])
        approved = [entry for entry in entries if "approved" in entry]
        for entry in approved:
            self.assertIs(True, entry["approved"], entry["id"])
            self.assertTrue(entry.get("version", "").strip(), entry["id"])
            self.assertNotIn("draft", entry["accepted_by"], entry["id"])
        self.assertEqual(130, len(approved))
        self.assertEqual(9, sum(1 for entry in approved if entry["package"] == "python"))
        keys = [(entry["id"], entry["package"], entry.get("version")) for entry in entries]
        self.assertEqual(len(keys), len(set(keys)))

    def test_gate_sh_installs_helm_from_the_pin_file(self) -> None:
        text = GATE.read_text(encoding="utf-8")
        self.assertIn("scripts/ci/tool-pins.json", text)
        self.assertNotRegex(text, r'(?m)^HELM_SHA256="[0-9a-f]{64}"')
        self.assertNotIn("get.helm.sh", text)
        self.assertLess(text.index("sha256sum -c"), text.index("tar -xzf"))
        self.assertIn("HELM_CHECKSUM_MISMATCH", text)
        self.assertLess(text.index("curl --fail"), text.index("unset HTTP_PROXY"))

    def test_the_helm_pin_is_the_one_the_gate_used(self) -> None:
        helm = json.loads(PINS_PATH.read_text(encoding="utf-8"))["tools"]["helm"]
        self.assertEqual("v4.3.2", helm["version"])
        self.assertEqual("https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz", helm["url"])
        self.assertEqual("d1c0278d46beab79582d7e50f5b3dc206944ba8e577cde618513fd07daa53983", helm["sha256"])


class CiFileTests(unittest.TestCase):
    def job(self, name: str) -> str:
        text = GITLAB_CI.read_text(encoding="utf-8")
        found = re.search(rf"(?ms)^{name}:\n(.*?)(?=^\S|\Z)", text)
        self.assertIsNotNone(found, f"no {name} job")
        return found.group(1)

    def test_the_scan_job_runs_on_a_schedule_by_hand_and_by_trigger_only(self) -> None:
        job = self.job("scan")
        self.assertIn("stage: scan", job)
        rules = re.findall(r"(?m)^\s+- if: '(.*)'$", job)
        self.assertEqual(['$CI_PIPELINE_SOURCE == "schedule"', '$CI_PIPELINE_SOURCE == "web"', '$CI_PIPELINE_SOURCE == "trigger"'], rules)
        self.assertNotIn("push", job)

    def test_the_scan_job_runs_the_script_and_keeps_both_reports(self) -> None:
        job = self.job("scan")
        self.assertIn("python3 scripts/ci/scan.py", job)
        self.assertIn("scan-report.md", job)
        self.assertIn("scan-report.json", job)
        self.assertIn("when: always", job)
        self.assertIn("image: $CI_PYTHON_IMAGE", job)

    def test_the_stages_put_scan_after_gate_and_the_gate_never_runs_on_a_push(self) -> None:
        text = GITLAB_CI.read_text(encoding="utf-8")
        self.assertIn("stages: [gate, scan]", text)
        gate = self.job("gate")
        self.assertIn("stage: gate", gate)
        self.assertEqual(['$CI_PIPELINE_SOURCE == "schedule"', '$CI_PIPELINE_SOURCE == "web"', '$CI_PIPELINE_SOURCE == "trigger"'],
                         re.findall(r"(?m)^\s+- if: '(.*)'$", gate))
        self.assertNotIn("push", gate)
        self.assertIn("- bash scripts/ci/gate.sh", gate)
        self.assertIn("timeout: 120m", gate)
        self.assertRegex(gate, r"artifacts:\n    when: always\n(?:    .*\n)*?      - gate\.log")

    def test_site_settings_stay_in_the_variables_block(self) -> None:
        text = GITLAB_CI.read_text(encoding="utf-8")
        scan_script = SCAN_PATH.read_text(encoding="utf-8")
        self.assertNotRegex(scan_script, r"\d+\.\d+\.\d+\.\d+")
        # Every host named in the CI file's site variables stays there: none reaches the scan script.
        site_block = text.split("\ngate:", 1)[0]
        site_hosts = {host for host in re.findall(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", site_block) if re.search(r"\.[a-z]{2,}$", host)}
        self.assertTrue(site_hosts)
        for host in site_hosts:
            self.assertNotIn(host, scan_script)
        self.assertEqual(1, text.count("ociproxy"))

    def test_the_github_workflow_runs_the_scan_only_on_a_schedule_or_by_hand(self) -> None:
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^  schedule:")
        scan = re.search(r"(?ms)^  scan:\n(.*)", text)
        self.assertIsNotNone(scan)
        self.assertIn("python3 scripts/ci/scan.py", scan.group(1))
        self.assertIn("github.event_name != 'pull_request'", scan.group(1))
        self.assertIn("github.event_name != 'schedule'", re.search(r"(?ms)^  gate:\n(.*?)^  scan:", text).group(1))


class ScanScriptDependencyTests(unittest.TestCase):
    def test_scan_py_imports_only_the_standard_library(self) -> None:
        tree = ast.parse(SCAN_PATH.read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
        self.assertLessEqual(names, set(sys.stdlib_module_names))


if __name__ == "__main__":
    unittest.main()
