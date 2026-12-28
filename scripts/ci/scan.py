#!/usr/bin/env python3
"""Dependency vulnerability scan for CI (R13-DEP-SCAN-CI).  Standard library only.

Fetches the pinned scanner (scripts/ci/tool-pins.json: exact URL, SHA-256 checked before it is opened, and cross-checked
against the release's published checksums), updates its vulnerability database, scans the three locked Python packages
sets (deploy/wheelhouse/*.lock) and, when given an image reference, the image, then writes scan-report.md and scan-report.json.

Two modes:
  daily (no flag)  a fixable finding fails once it is older than its response target (Critical 3 days, High 14,
                   Medium 45); younger ones and findings with no fix only warn.
  --release        any finding with a fix available fails, whatever its age and severity, and every Critical and High
                   finding with no fix fails too, unless a live accepted risk covers it.  Use it before a release.

Accepted risks (scripts/ci/accepted-risks.json) need id, package, reason, accepted_by (the owner) and expires, at most 90
days after today.  Optional: "version" (the entry then covers only that installed version of the package) and
"approved" (false marks a draft awaiting operator approval; a draft accepts nothing in either mode).  An entry is live
when it is approved (or has no "approved" field) and has not expired.

Both reports list every unfixed Critical and High finding, accepted or not, and name the mode.

Exit codes:
  0  clean, or only warnings
  1  daily: a fixable finding older than its response target is not accepted; release: a fixable finding, or an unfixed
     Critical or High finding, is not covered by a live accepted risk; either mode: an accepted risk has expired
  2  the scanner or its database cannot be trusted: it could not be fetched, a hash did not match, the pinned scanner is
     older than its limit or named in its own advisory feed, the database is older than 3 days or has no date, or a
     checked-in file is malformed (an accepted risk missing a field, or expiring more than 90 days after today).
     Nothing passes silently on a stale scanner or database.

Site settings (proxy, a mirrored database address) are environment variables of the CI job; none is written here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCANNER = "grype"
TARGET_DAYS = {"critical": 3, "high": 14, "medium": 45}
MAX_DATABASE_AGE_DAYS = 3
WARN_FRACTION = 0.8
LINES_SHOWN = 15
SEVERITIES = ("critical", "high", "medium", "low")
ADVISORY_FEEDS = {"grype": "https://api.github.com/repos/anchore/grype/security-advisories?per_page=100"}
ACCEPTED_FIELDS = ("id", "package", "reason", "accepted_by", "expires")
MAX_ACCEPTANCE_DAYS = 90
BLOCKING_UNFIXED = ("critical", "high")
DRAFT = "draft awaiting operator approval"


class ScannerUnavailable(Exception):
    """The scanner or its database cannot be used or trusted (exit 2)."""


class HashMismatch(ScannerUnavailable):
    """A downloaded file does not match the pinned or the published SHA-256."""


class ConfigError(ScannerUnavailable):
    """A checked-in input file is malformed (exit 2)."""


@dataclass(frozen=True)
class Finding:
    id: str
    package: str
    version: str
    severity: str
    fixable: bool
    fix_date: date | None
    source: str


def plural(count: int, word: str = "day") -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def load_json(path: Path, what: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{what} {path} cannot be read: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise ConfigError(f"{what} {path} is not a schema 1 file")
    return data


def load_pins(path: Path) -> dict:
    return load_json(path, "tool pin file")


def load_accepted(path: Path, today: date | None = None) -> list[dict]:
    """The checked-in accepted risks.  A malformed entry, or one that would outlive the 90-day limit, refuses the whole
    file (ConfigError, exit 2): it is a policy-file error to fix in review, not a finding to weigh."""
    today = today or datetime.now(timezone.utc).date()
    entries = load_json(path, "accepted risk file").get("accepted")
    if not isinstance(entries, list):
        raise ConfigError(f"accepted risk file {path} has no 'accepted' list")
    for number, entry in enumerate(entries, 1):
        for field in ACCEPTED_FIELDS:
            if not isinstance(entry, dict) or not str(entry.get(field, "")).strip():
                raise ConfigError(f"accepted risk {number} in {path} is missing '{field}'")
        try:
            expires = date.fromisoformat(entry["expires"])
        except ValueError as exc:
            raise ConfigError(f"accepted risk {number} in {path}: 'expires' is not a date (YYYY-MM-DD)") from exc
        if expires > today + timedelta(days=MAX_ACCEPTANCE_DAYS):
            raise ConfigError(f"accepted risk {number} ({entry['id']}) in {path} expires {entry['expires']}, more than "
                              f"{MAX_ACCEPTANCE_DAYS} days after {today.isoformat()}: an acceptance lasts at most {MAX_ACCEPTANCE_DAYS} days")
        if "approved" in entry and not isinstance(entry["approved"], bool):
            raise ConfigError(f"accepted risk {number} in {path}: 'approved' must be true or false")
        if "version" in entry and (not isinstance(entry["version"], str) or not entry["version"].strip()):
            raise ConfigError(f"accepted risk {number} in {path}: 'version' must be a non-empty package version")
    return entries


def is_draft(entry: dict) -> bool:
    """An entry with "approved": false is a draft and never counts as live; no field means approved."""
    return entry.get("approved", True) is False


def covers(entry: dict, item: Finding) -> bool:
    return entry["id"] == item.id and entry["package"] == item.package and entry.get("version", item.version) == item.version


# ---------------------------------------------------------------- fetching the scanner

def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256(path: Path, expected: str) -> None:
    actual = sha256_of(path)
    if actual != expected.lower():
        raise HashMismatch(f"{Path(path).name} has SHA-256 {actual}, not the pinned {expected}; refusing to use it")


def download_file(url: str, dest: Path) -> None:
    """Download over https, through whatever proxy the job's environment names."""
    if not url.startswith("https://"):
        raise ScannerUnavailable(f"refusing a non-https download address: {url}")
    try:
        with urllib.request.urlopen(url, timeout=120) as reply, open(dest, "wb") as out:
            for chunk in iter(lambda: reply.read(1 << 20), b""):
                out.write(chunk)
    except (OSError, urllib.error.URLError) as exc:
        raise ScannerUnavailable(f"could not download {url}: {exc}") from exc


def published_checksum(listing: str, filename: str) -> str | None:
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == filename and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return parts[0].lower()
    return None


def fetch_scanner(name: str, pin: dict, workdir: Path, *, download=download_file) -> Path:
    """Download the pinned release, check its hash before opening it, and return the extracted program."""
    workdir = Path(workdir)
    archive = workdir / Path(pin["url"]).name
    download(pin["url"], archive)
    verify_sha256(archive, pin["sha256"])
    listing = workdir / "published-checksums.txt"
    download(pin["checksums_url"], listing)
    published = published_checksum(listing.read_text(encoding="utf-8", errors="replace"), archive.name)
    if published != pin["sha256"].lower():
        raise HashMismatch(f"the release's published checksums do not confirm the pinned SHA-256 for {archive.name}")
    target = workdir / name
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            members = [m for m in bundle.getmembers() if m.isfile() and Path(m.name).name == name]
            if len(members) != 1:
                raise ScannerUnavailable(f"{archive.name} does not hold exactly one file named {name}")
            source = bundle.extractfile(members[0])
            if source is None:
                raise ScannerUnavailable(f"{archive.name}: {name} cannot be read")
            target.write_bytes(source.read())
    except (OSError, tarfile.TarError) as exc:
        raise ScannerUnavailable(f"{archive.name} cannot be unpacked: {exc}") from exc
    target.chmod(0o755)
    return target


class GrypeScanner:
    """The pinned scanner, with its database kept inside the job's work folder."""

    def __init__(self, binary: Path, workdir: Path) -> None:
        self.binary = str(binary)
        self.env = dict(os.environ, GRYPE_DB_CACHE_DIR=str(Path(workdir) / "db"), GRYPE_CHECK_FOR_APP_UPDATE="false")

    def call(self, args: list[str], *, update: bool, timeout: int) -> subprocess.CompletedProcess:
        env = dict(self.env, GRYPE_DB_AUTO_UPDATE="true" if update else "false")
        try:
            done = subprocess.run([self.binary, *args], env=env, capture_output=True, text=True, timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ScannerUnavailable(f"the scanner could not run: {exc}") from exc
        if done.returncode != 0:
            text = done.stderr.strip()[-400:] or "the scanner printed no error text"
            raise ScannerUnavailable(f"the scanner failed ({done.returncode}): {text}")
        return done

    def prepare(self) -> None:
        self.call(["db", "update"], update=True, timeout=900)

    def scan(self, target: str) -> dict:
        # not quiet: the scanner explains a failure only when it is allowed to log; its report is on stdout and the log is on stderr
        done = self.call([target, "-o", "json"], update=False, timeout=900)
        try:
            return json.loads(done.stdout)
        except ValueError as exc:
            raise ScannerUnavailable(f"the scanner printed output that is not JSON: {exc}") from exc


def default_scanner(pin: dict, workdir: Path) -> GrypeScanner:
    binary = fetch_scanner(SCANNER, pin, workdir)
    scanner = GrypeScanner(binary, workdir)
    scanner.prepare()
    return scanner


# ---------------------------------------------------------------- the scanner's own advisories

def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text.split("-")[0]))


def in_range(version: str, expression: str | None) -> bool:
    if not expression:
        return False
    have = version_tuple(version)
    for clause in expression.split(","):
        found = re.fullmatch(r"\s*(>=|<=|>|<|=)?\s*v?([\d.]+)\s*", clause)
        if not found:
            return False
        want = version_tuple(found.group(2))
        op = found.group(1) or "="
        if not {">=": have >= want, "<=": have <= want, ">": have > want, "<": have < want, "=": have == want}[op]:
            return False
    return True


def advisories_naming(feed: list[dict], version: str) -> list[str]:
    hits = []
    for advisory in feed:
        if advisory.get("withdrawn_at"):
            continue
        if any(in_range(version, v.get("vulnerable_version_range")) for v in advisory.get("vulnerabilities", [])):
            hits.append(str(advisory.get("ghsa_id") or advisory.get("cve_id") or "advisory"))
    return hits


def fetch_advisories(name: str) -> list[dict] | None:
    """The scanner's own published advisories, or None when the feed could not be read."""
    url = ADVISORY_FEEDS.get(name)
    if url is None:
        return []
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            data = json.loads(reply.read())
    except (OSError, urllib.error.URLError, ValueError):
        return None
    return data if isinstance(data, list) else None


# ---------------------------------------------------------------- reading scanner output

def normal_severity(text: str) -> str:
    lowered = str(text).lower()
    return lowered if lowered in SEVERITIES else "low"


def source_of(match: dict, fallback: str) -> str:
    locations = match.get("artifact", {}).get("locations") or []
    if locations:
        name = Path(str(locations[0].get("path", ""))).name
        found = re.fullmatch(r"(.+)-requirements\.txt", name)
        if found:
            return f"{found.group(1)}.lock"
    return fallback


def parse_findings(doc: dict, fallback: str) -> list[Finding]:
    seen: dict[tuple, Finding] = {}
    for item in doc.get("matches", []):
        vuln = item.get("vulnerability", {})
        art = item.get("artifact", {})
        fix = vuln.get("fix", {})
        dates = [date.fromisoformat(str(a["date"])[:10]) for a in fix.get("available", []) if a.get("date")]
        finding = Finding(
            id=str(vuln.get("id", "?")), package=str(art.get("name", "?")), version=str(art.get("version", "?")),
            severity=normal_severity(vuln.get("severity", "")), fixable=fix.get("state") == "fixed",
            fix_date=min(dates) if dates else None, source=source_of(item, fallback),
        )
        seen.setdefault((finding.id, finding.package, finding.version, finding.source), finding)
    return list(seen.values())


def database_built(doc: dict) -> datetime:
    status = doc.get("descriptor", {}).get("db", {}).get("status", {})
    built = status.get("built")
    if not built or status.get("valid") is False:
        raise ScannerUnavailable("the scanner reports no valid vulnerability database date")
    try:
        return datetime.fromisoformat(str(built).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ScannerUnavailable(f"the scanner's database date {built!r} cannot be read") from exc


# ---------------------------------------------------------------- the verdict

@dataclass
class Report:
    scanner_name: str
    scanner_version: str
    pin_age: int
    max_age: int
    image: str | None
    sources: list[str]
    db_built: str | None = None
    db_age: int | None = None
    findings: list[Finding] | None = None
    failures: list[str] | None = None
    trust_failures: list[str] | None = None
    warnings: list[str] | None = None
    accepted: list[dict] | None = None
    mode: str = "daily"
    unfixed: list[dict] | None = None

    @property
    def code(self) -> int:
        if self.trust_failures:
            return 2
        return 1 if self.failures else 0


def judge(report: Report, findings: list[Finding], accepted: list[dict], today: date, *, release: bool = False) -> None:
    findings = sorted(findings, key=lambda item: (SEVERITIES.index(item.severity), item.package, item.id))
    report.findings = findings
    report.failures, report.warnings, report.accepted, report.unfixed = report.failures or [], report.warnings or [], [], []
    used: set[int] = set()
    for entry in accepted:
        if date.fromisoformat(entry["expires"]) < today:
            report.failures.append(f"accepted risk {entry['id']} for {entry['package']} expired on {entry['expires']}: fix the finding, or renew the acceptance with a new reason")
    unfixable = 0
    for item in findings:
        holders = [n for n, e in enumerate(accepted) if covers(e, item)]
        used.update(holders)
        current = [accepted[n] for n in holders if date.fromisoformat(accepted[n]["expires"]) >= today]
        live = [e for e in current if not is_draft(e)]
        draft = any(is_draft(e) for e in current)
        entry = live[0] if live else None
        label = f"{item.id} {item.package} {item.version} ({item.severity}, {item.source})"
        if not item.fixable and item.severity in BLOCKING_UNFIXED:
            report.unfixed.append({
                "id": item.id, "package": item.package, "version": item.version, "severity": item.severity, "source": item.source,
                "accepted": entry is not None, "draft": entry is None and draft,
                "reason": entry["reason"] if entry else None, "accepted_by": entry["accepted_by"] if entry else None,
                "expires": entry["expires"] if entry else None,
            })
        if entry is not None:
            report.accepted.append({"id": item.id, "package": item.package, "reason": entry["reason"], "accepted_by": entry["accepted_by"], "expires": entry["expires"]})
            continue
        draft_note = f"; its accepted risk is a {DRAFT}, so it accepts nothing" if draft else ""
        if release and item.fixable:
            report.failures.append(f"{label}: a fix is available; a release needs it fixed or covered by a live accepted risk{draft_note}")
            continue
        if release and item.severity in BLOCKING_UNFIXED:
            report.failures.append(f"{label}: no fix available; a release needs a live accepted risk for every unfixed Critical and High finding{draft_note}")
            continue
        if draft:
            report.warnings.append(f"{label}: its accepted risk is a {DRAFT}, so it accepts nothing")
        if not item.fixable:
            unfixable += 1
            continue
        target = TARGET_DAYS.get(item.severity)
        if target is None:
            continue
        if item.fix_date is None:
            report.failures.append(f"{label}: fix date unknown (a fix exists), so it is treated as past its {plural(target)} target")
            continue
        age = (today - item.fix_date).days
        text = f"{label}: fix available for {plural(age)}, target {plural(target)}"
        (report.failures if age > target else report.warnings).append(text)
    if unfixable:
        report.warnings.append(f"{plural(unfixable, 'finding')} with no fix available yet (not counted against the targets)")
    for number, entry in enumerate(accepted):
        if number not in used and date.fromisoformat(entry["expires"]) >= today:
            report.warnings.append(f"accepted risk {entry['id']} for {entry['package']} is for a finding no longer reported: remove it")


def counts(report: Report) -> dict:
    by = {name: 0 for name in SEVERITIES}
    for item in report.findings or []:
        by[item.severity] += 1
    return {"by_severity": by, "unfixable": sum(1 for i in report.findings or [] if not i.fixable), "total": len(report.findings or [])}


def shown(items: list[str]) -> list[str]:
    """Bullet lines for the one-page report: the first few, then a count; scan-report.json keeps every one."""
    lines = [f"- {text}" for text in items[:LINES_SHOWN]]
    if len(items) > LINES_SHOWN:
        lines.append(f"- and {len(items) - LINES_SHOWN} more (all of them are in scan-report.json)")
    return lines


MODE_TEXT = {
    "daily": "daily (a fixable finding fails past its response target: Critical 3 days, High 14, Medium 45)",
    "release": "release (every fixable finding, and every unfixed Critical and High finding, needs a fix or a live accepted risk)",
}


def unfixed_line(entry: dict) -> str:
    head = f"- {entry['id']} {entry['package']} {entry['version']} ({entry['severity']}, {entry['source']}): "
    if entry["accepted"]:
        return head + f"accepted until {entry['expires']} by {entry['accepted_by']}: {entry['reason']}"
    return head + ("NOT accepted (its accepted risk is a " + DRAFT + ")" if entry["draft"] else "NOT accepted")


def write_reports(report: Report, out: Path) -> None:
    code = report.code
    tally = counts(report)
    payload = {
        "schema": 1, "exit_code": code,
        "scanner": {"name": report.scanner_name, "version": report.scanner_version, "pin_age_days": report.pin_age, "max_age_days": report.max_age},
        "database": {"built": report.db_built, "age_days": report.db_age, "limit_days": MAX_DATABASE_AGE_DAYS},
        "sources": report.sources, "image": report.image, "findings": tally,
        "failures": (report.trust_failures or []) + (report.failures or []), "warnings": report.warnings or [], "accepted": report.accepted or [],
        "mode": report.mode, "unfixed_critical_high": report.unfixed or [],
    }
    (out / "scan-report.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    db = f"built {report.db_built}, database age {plural(report.db_age)} (limit {plural(MAX_DATABASE_AGE_DAYS)})" if report.db_age is not None else "not read"
    image = f"image: {report.image}" if report.image else "image: not scanned (no image reference was given)"
    lines = [
        "# Dependency scan report", "",
        f"Result: {'PASS' if code == 0 else 'FAIL'} (exit {code})", "",
        f"- Mode: {MODE_TEXT[report.mode]}",
        f"- Scanner: {report.scanner_name} {report.scanner_version}, pin age {plural(report.pin_age)} (limit {plural(report.max_age)})",
        f"- Database: {db}",
        f"- Scanned: {', '.join(report.sources)}; {image}", "",
        "## Findings by severity", "", "| Severity | Count |", "| --- | --- |",
        *[f"| {name} | {tally['by_severity'][name]} |" for name in SEVERITIES], "",
    ]
    for title, items in (("Failures", (report.trust_failures or []) + (report.failures or [])), ("Warnings", report.warnings or [])):
        lines += [f"## {title}", ""] + (shown(items) if items else ["None."]) + [""]
    lines += ["## Accepted risks", ""]
    lines += [f"- {a['id']} {a['package']}: {a['reason']} (accepted by {a['accepted_by']}, expires {a['expires']})" for a in report.accepted or []] or ["None."]
    # every one, never cut to LINES_SHOWN: this is the list a release reviewer signs off
    lines += ["", "## Unfixed Critical and High", ""]
    if report.db_built is None:
        lines.append("Not read: the scan did not complete.")
    else:
        lines += [unfixed_line(u) for u in report.unfixed or []] or ["None."]
    (out / "scan-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- running

def prepare_lock_folder(locks_dir: Path, folder: Path) -> list[str]:
    """The scanner reads requirements files by name, so each lock is copied as <name>-requirements.txt."""
    names = []
    for lock in sorted(Path(locks_dir).glob("*.lock")):
        (folder / f"{lock.stem}-requirements.txt").write_bytes(lock.read_bytes())
        names.append(lock.name)
    if not names:
        raise ConfigError(f"no *.lock files in {locks_dir}")
    return names


def run(argv: list[str] | None = None, *, scanner_factory=None, advisories=None, today: date | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan the locked Python packages and, optionally, an image.")
    parser.add_argument("--image", help="an image reference the scanner can read, for example registry:host/name:tag or docker-archive:file.tar")
    parser.add_argument("--out", default=".", help="folder for scan-report.md and scan-report.json")
    parser.add_argument("--pins", default=str(ROOT / "scripts" / "ci" / "tool-pins.json"))
    parser.add_argument("--accepted", default=str(ROOT / "scripts" / "ci" / "accepted-risks.json"))
    parser.add_argument("--locks-dir", default=str(ROOT / "deploy" / "wheelhouse"))
    parser.add_argument("--release", action="store_true",
                        help="release gate: every fixable finding and every unfixed Critical and High finding fails unless a live accepted risk covers it")
    args = parser.parse_args(argv)
    today = today or datetime.now(timezone.utc).date()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        pin = load_pins(Path(args.pins))["tools"][SCANNER]
        accepted = load_accepted(Path(args.accepted), today)
    except (ConfigError, KeyError) as exc:
        print(f"scan.py: {exc if isinstance(exc, ConfigError) else f'no {SCANNER} pin in {args.pins}'}", file=sys.stderr)
        return 2
    pin_age = (today - date.fromisoformat(pin["released"])).days
    report = Report(SCANNER, pin["version"], pin_age, int(pin["max_age_days"]), args.image, [], failures=[], trust_failures=[], warnings=[],
                    mode="release" if args.release else "daily")
    if pin_age > report.max_age:
        report.trust_failures.append(f"the pinned scanner {SCANNER} {pin['version']} is {plural(pin_age)} old, older than its limit of {plural(report.max_age)}: renew the pin with the refresh script")
    elif pin_age >= WARN_FRACTION * report.max_age:
        report.warnings.append(f"the pinned scanner is {plural(pin_age)} old, past 80% of its limit of {plural(report.max_age)}: renew the pin with the refresh script")
    feed = (advisories or fetch_advisories)(SCANNER)
    if feed is None:
        report.warnings.append("the scanner's own advisory feed could not be read, so its advisories were not checked this time")
    else:
        for ghsa in advisories_naming(feed, pin["version"]):
            report.trust_failures.append(f"the scanner's own advisory feed names the pinned version {pin['version']}: {ghsa}; renew the pin with the refresh script")
    if report.trust_failures:
        return finish(report, [], accepted, today, out)
    with tempfile.TemporaryDirectory(prefix="fc-scan-") as tmp:
        work = Path(tmp)
        try:
            scanner = (scanner_factory or default_scanner)(pin, work)
            folder = work / "locks"
            folder.mkdir()
            report.sources = prepare_lock_folder(Path(args.locks_dir), folder)
            docs = [(scanner.scan(f"dir:{folder}"), "locks")]
            if args.image:
                docs.append((scanner.scan(args.image), "image"))
            built = min(database_built(doc) for doc, _ in docs)
        except ScannerUnavailable as exc:
            report.trust_failures.append(str(exc))
            return finish(report, [], accepted, today, out)
    report.db_built = built.strftime("%Y-%m-%d %H:%M UTC")
    report.db_age = (today - built.date()).days
    if report.db_age > MAX_DATABASE_AGE_DAYS:
        report.trust_failures.append(f"the vulnerability database is {plural(report.db_age)} old; the limit is {plural(MAX_DATABASE_AGE_DAYS)}")
    findings = [item for doc, label in docs for item in parse_findings(doc, label)]
    return finish(report, findings, accepted, today, out)


def finish(report: Report, findings: list[Finding], accepted: list[dict], today: date, out: Path) -> int:
    if report.db_built is not None:
        judge(report, findings, accepted, today, release=report.mode == "release")
    else:
        report.findings, report.accepted, report.unfixed = [], [], []
    write_reports(report, out)
    for text in (report.trust_failures or []) + (report.failures or [])[:LINES_SHOWN]:
        print(f"scan.py: FAIL: {text}", file=sys.stderr)
    if len(report.failures or []) > LINES_SHOWN:
        print(f"scan.py: FAIL: and {len(report.failures) - LINES_SHOWN} more (see scan-report.json)", file=sys.stderr)
    for text in (report.warnings or [])[:LINES_SHOWN]:
        print(f"scan.py: warning: {text}")
    tally = counts(report)["by_severity"]
    print(f"scan.py: {report.scanner_name} {report.scanner_version} ({report.mode} mode): " + ", ".join(f"{n} {tally[n]}" for n in SEVERITIES) + f"; exit {report.code}")
    return report.code


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
