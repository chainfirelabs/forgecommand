"""The controller's policy, retry and capacity documents, versioned (Stage 17b.3a, D-028 and D-041).

The controller's durable state is the source of truth for three documents: ``policies`` (the policy profiles, the operating-profile catalog, the check catalog and the review
policies), ``retry`` (the retry rules) and ``capacity`` (the capacity pools).  Every change appends one immutable version (the whole document, its digest, the version it was
based on, how it arrived, who changed it, when and why).  Reading returns the newest version.  A change names the version it was based on and is refused when that is no longer
the newest.  An invalid document is never stored, and so never applied.

The files in ``config/`` serve first setup and ``forgecommand policy import|export``.  The first start after an upgrade imports the files as they are, as version 1 of each
document, audited, so nothing widens.  From then on the controller's version is the one every part of the product reads, through ``read_current`` (for code that has no
controller) or ``Controller.policy_body`` and friends (which use the same rows): a change is seen by new work at once, with no restart.  A past decision keeps the digest of the
policy it was made under, because the effective-policy ledger records it.  The shared retry rules are read when work fails, so a new
version of them also reaches work that already started.

Nothing here holds a secret.  The audit trail and the overview name the checks of the check catalog and never their programs or arguments.
"""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__
from . import capacity as capacity_module
from . import check_catalog
from . import policy_rules
from .assessment_connections import GATE_KEY
from .config import Settings, load_object
from .environment_contracts import payload_sha256
from .errors import ConductorError, ConfigurationError
from .failures import RetryPolicy, explicit_rules
from .legacy_translation import neutral_flags, neutral_operating
from .policy import PolicyEngine
from .profiles import (CATALOG_KEY, OperatingPolicyRefusal, effective_policy_for, parse_repository_profile, validate_catalog)
from .review_policy import parse_policy as parse_review_policy

POLICY = "policy-documents-1"
POLICIES, RETRY, CAPACITY = "policies", "retry", "capacity"
DOCUMENT_KEYS = (POLICIES, RETRY, CAPACITY)
SOURCES = ("first-start", "import", "workstation", "admin-page")
MAX_DOCUMENT_BYTES = 65_536
MAX_HISTORY = 50
MIN_SCHEMA = 54
WORDS = {POLICIES: "the policies", RETRY: "the retry rules", CAPACITY: "the capacity pools"}
FILE_WORDS = {POLICIES: "config/policies.json", RETRY: "config/retry-policy.json", CAPACITY: "config/capacity-policy.json"}
OUTDATED = "These {words} changed since you looked; review them again."
_PROFILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
POLICIES_KEYS = frozenset({"schema_version", "version", "check_catalog", "profiles", CATALOG_KEY, "review_policies"})
RETRY_KEYS = frozenset({"schema_version", "version", "rules"})
RULE_KEYS = frozenset({"action", "max_retries", "delays_seconds"})
MAX_DELAY_SECONDS = 7 * 24 * 3600
MAX_DELAYS = 20
MAX_RETRIES = 1000


class PolicyStoreError(ConductorError):
    """A plain refusal about the policy documents; nothing was changed."""


class PolicyInvalid(PolicyStoreError):
    """A document that would not be valid; it is never stored."""


class PolicyOutdated(PolicyStoreError):
    """The change was based on a version that is no longer the newest."""


@dataclass(frozen=True)
class Current:
    """One stored version of a document."""
    key: str
    version: int
    document: dict[str, Any]
    digest: str
    source: str
    changed_at: str
    changed_by: str
    reason: str
    based_on: int = 0

    def public(self) -> dict[str, Any]:
        return {"key": self.key, "version": self.version, "digest": self.digest, "source": self.source, "changed_at": self.changed_at, "changed_by": self.changed_by, "reason": self.reason}


@dataclass(frozen=True)
class CurrentDocument:
    """What a reader gets: the document, which version it is (0 when it comes from the file because nothing was imported yet) and where it came from."""
    key: str
    document: dict[str, Any]
    version: int
    digest: str
    origin: str          # 'controller' or 'file'


def now_text(clock: Callable[[], datetime] | None = None) -> str:
    return (clock() if clock else datetime.now(UTC)).astimezone(UTC).isoformat(timespec="seconds")


def encode(document: Mapping[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest_of(document: Mapping[str, Any]) -> str:
    return payload_sha256(dict(document))


# ------------------------------------------------------------------------------------------------------------ validation
def _short(exc: BaseException) -> str:
    text = str(exc).replace("\n", " ")
    for marker in (" No new work is claimed", " Nothing was changed"):
        if marker in text:
            text = text.split(marker)[0]
    return text[:300]


def policies_problems(document: Any) -> list[str]:
    """Every reason the policies document cannot be used, in plain words (empty: it is valid).  Uses the parsers and the composition the controller applies when it uses it."""
    if not isinstance(document, dict):
        return ["the policies must be a JSON object"]
    problems: list[str] = []
    if document.get("schema_version") != "1.0":
        problems.append("schema_version must be '1.0'")
    version = document.get("version", "unknown")
    if not isinstance(version, str) or not 1 <= len(version) <= 64:
        problems.append("version must be text of 1 to 64 characters")
    unknown = sorted(str(key) for key in set(document) - POLICIES_KEYS)
    if unknown:
        problems.append(f"it has key(s) the controller does not understand: {', '.join(unknown[:5])}")
    profiles = document.get("profiles", {})
    if not isinstance(profiles, dict):
        return [*problems, "profiles must be an object"]
    for name, body in sorted(profiles.items()):
        if not isinstance(name, str) or not _PROFILE_NAME.fullmatch(name):
            problems.append(f"the profile name {str(name)[:60]!r} must be letters, digits and . _ - (up to 63 characters)")
            continue
        try:
            parse_repository_profile(name, body)
        except OperatingPolicyRefusal as exc:
            problems.append(_short(exc))
    catalog = document.get(CATALOG_KEY, {})
    if not isinstance(catalog, dict):
        problems.append(f"{CATALOG_KEY} must be an object")
    else:
        problems.extend(f"{reason}" if reason.startswith("operating") else f"operating profile {key!r}: {reason}" for key, reason in validate_catalog(document).items() if reason is not None)
    reviews = document.get("review_policies", {})
    if not isinstance(reviews, dict):
        problems.append("review_policies must be an object")
    else:
        for key, body in sorted(reviews.items()):
            try:
                parsed = parse_review_policy(body)
                if parsed.policy_id != key:
                    problems.append(f"review policy {key!r} must have the same policy_id")
            except ConfigurationError as exc:
                problems.append(f"review policy {str(key)[:60]!r}: {_short(exc)}")
    if "check_catalog" in document:
        catalog_value = document["check_catalog"]
        try:
            check_catalog.resolve(document, sorted(catalog_value["checks"]) if isinstance(catalog_value, dict) and isinstance(catalog_value.get("checks"), dict) else [])
        except (ConfigurationError, KeyError, TypeError) as exc:
            problems.append(f"the check catalog is not valid ({_short(exc)})")
    if not problems:
        for name in sorted(profiles):
            try:
                effective_policy_for(document, name)
            except (OperatingPolicyRefusal, ConfigurationError) as exc:
                problems.append(_short(exc))
    return problems[:20]


def retry_problems(document: Any) -> list[str]:
    if not isinstance(document, dict):
        return ["the retry rules must be a JSON object"]
    problems: list[str] = []
    unknown = sorted(str(key) for key in set(document) - RETRY_KEYS)
    if unknown:
        problems.append(f"it has key(s) the controller does not understand: {', '.join(unknown[:5])}")
    try:
        RetryPolicy(document)
    except (ConfigurationError, TypeError, ValueError) as exc:
        problems.append(_short(exc))
    rules = document.get("rules")
    if isinstance(rules, dict):
        for name, rule in sorted(rules.items()):
            if not isinstance(rule, dict):
                continue
            if set(rule) - RULE_KEYS:
                problems.append(f"the rule for {name} has key(s) the controller does not understand: {', '.join(sorted(str(key) for key in set(rule) - RULE_KEYS)[:5])}")
            maximum, delays = rule.get("max_retries"), rule.get("delays_seconds", [])
            if isinstance(maximum, int) and not isinstance(maximum, bool) and maximum > MAX_RETRIES:
                problems.append(f"the rule for {name} allows more than {MAX_RETRIES} retries")
            if isinstance(delays, list) and (len(delays) > MAX_DELAYS or any(isinstance(item, int) and item > MAX_DELAY_SECONDS for item in delays)):
                problems.append(f"the rule for {name} has more than {MAX_DELAYS} delays or a delay longer than seven days")
    return problems[:20]


def capacity_problems(document: Any) -> list[str]:
    try:
        capacity_module.validate_policy(document)
    except ConfigurationError as exc:
        return [_short(exc)]
    return []


def problems_of(key: str, document: Any) -> list[str]:
    if key == POLICIES:
        found = policies_problems(document)
    elif key == RETRY:
        found = retry_problems(document)
    elif key == CAPACITY:
        found = capacity_problems(document)
    else:
        return [f"{str(key)[:40]!r} is not a policy document"]
    if not found and len(encode(document).encode("utf-8")) > MAX_DOCUMENT_BYTES:
        found = [f"it is larger than {MAX_DOCUMENT_BYTES // 1024} KiB"]
    return found


def validate(key: str, document: Any) -> None:
    """Raise ``PolicyInvalid`` (in plain words) unless the document could be used as it is."""
    found = problems_of(key, document)
    if found:
        raise PolicyInvalid(f"{WORDS.get(key, 'the document').capitalize()} would not be valid: {'; '.join(found[:3])}"
                            f"{' (and more)' if len(found) > 3 else ''}. A document that is not valid is never stored, so nothing was changed. "
                            f"Fix it, or import a corrected file with: forgecommand policy import policies.json")


# ----------------------------------------------------------------------------------------------------------- the readers
COLUMNS = "doc_key,version,document_json,document_digest,based_on,source,changed_at,changed_by,reason"


def _row_current(row: Any) -> Current:
    """A stored version from a row selected with ``COLUMNS`` (read by position, so any row factory works).  A row whose document does not match its digest raises."""
    key, version, text, digest, based_on, source, changed_at, changed_by, reason = (row[index] for index in range(9))
    try:
        document = json.loads(text)
        if not isinstance(document, dict) or digest_of(document) != digest:
            raise ValueError("digest")
    except (ValueError, TypeError, ConfigurationError) as exc:
        raise PolicyStoreError(f"The stored {WORDS.get(key, 'document')} (version {int(version)}) cannot be trusted ({type(exc).__name__}), so nothing is read from it and no "
                               "new work is started under it. Restore the controller database from a backup (forgecommand backup verify, then forgecommand restore).") from None
    return Current(str(key), int(version), document, str(digest), str(source), str(changed_at), str(changed_by), str(reason), int(based_on))


def head_versions(connection: Any) -> dict[str, int]:
    """The newest version number of each stored document (a document that was never stored is absent)."""
    return {str(row[0]): int(row[1]) for row in connection.execute("SELECT doc_key,MAX(version) FROM policy_document_versions GROUP BY doc_key")}


def current_on(connection: Any, key: str) -> Current | None:
    row = connection.execute(f"SELECT {COLUMNS} FROM policy_document_versions WHERE doc_key=? ORDER BY version DESC LIMIT 1", (key,)).fetchone()
    return None if row is None else _row_current(row)


def file_document(settings: Settings, key: str) -> dict[str, Any]:
    """The configured file's content (first setup and import).  The capacity file may be absent: the built-in default is then the document."""
    if key == POLICIES:
        return load_object(Path(settings.policies))
    if key == RETRY:
        return load_object(Path(settings.retry_policy))
    load = capacity_module.load_policy_file(settings.root)
    if load.state != "VALID" or load.body is None:
        raise ConfigurationError(f"{FILE_WORDS[CAPACITY]} cannot be used ({load.reason})")
    return load.body


def read_current(settings: Settings, key: str, *, connection: Any | None = None) -> CurrentDocument:
    """The one accessor for code that has no controller (diagnostics, bridges, requalification, the command line).  It returns the controller's current version of the document.

    Only when there is nothing to read (no database file, a database older than schema 54, or a document that was never imported) does it fall back to the file the first start
    would import, and says so in ``origin``.  A stored version that cannot be trusted raises: unknown policy fails closed."""
    if key not in DOCUMENT_KEYS:
        raise PolicyStoreError(f"{str(key)[:40]!r} is not a policy document.")
    stored: Current | None = None
    if connection is not None:
        stored = current_on(connection, key) if _has_table(connection) else None
    else:
        path = Path(settings.database).expanduser().resolve()
        if path.is_file():
            try:
                with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=10)) as handle:
                    if int(handle.execute("PRAGMA user_version").fetchone()[0]) >= MIN_SCHEMA and _has_table(handle):
                        stored = current_on(handle, key)
            except sqlite3.Error as exc:
                # A database that exists but cannot be read is not "nothing stored": falling back to the file could apply a policy the controller has since changed (even one that
                # grants more).  Unknown policy fails closed.
                raise PolicyStoreError(f"The controller database could not be read ({type(exc).__name__}), so the policy it holds is unknown and the configuration file is not used in its place. "
                                       "Check the database (forgecommand doctor), or restore it from a backup.") from None
    if stored is not None:
        return CurrentDocument(key, stored.document, stored.version, stored.digest, "controller")
    document = file_document(settings, key)
    return CurrentDocument(key, document, 0, digest_of(document), "file")


def _has_table(connection: Any) -> bool:
    return connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='policy_document_versions'").fetchone() is not None


def policy_engine(settings: Settings) -> PolicyEngine:
    return PolicyEngine(read_current(settings, POLICIES).document)


def retry_policy(settings: Settings) -> RetryPolicy:
    return RetryPolicy(read_current(settings, RETRY).document)


def live_policies_body(settings: Settings, connection: Any | None = None) -> dict[str, Any]:
    return read_current(settings, POLICIES, connection=connection).document


# ------------------------------------------------------------------------------------------------------ changing and history
def project_profiles(connection: Any, document: Mapping[str, Any], now: str) -> None:
    """Keep the ``policy_profiles`` projection equal to the policies document (repositories refer to it)."""
    version = str(document.get("version", "unknown"))
    for policy_id, body in (document.get("profiles") or {}).items():
        connection.execute(
            """INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at)
               VALUES(?,?,?,?,?) ON CONFLICT(policy_id) DO UPDATE SET
               schema_version=excluded.schema_version, version=excluded.version,
               body_json=excluded.body_json
               WHERE policy_profiles.schema_version IS NOT excluded.schema_version
                  OR policy_profiles.version IS NOT excluded.version
                  OR policy_profiles.body_json IS NOT excluded.body_json""",
            (policy_id, document["schema_version"], version, json.dumps(body, sort_keys=True), now),
        )


def _metadata(connection: Any, key: str, value: str, now: str) -> None:
    connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at "
                       "WHERE controller_metadata.value IS NOT excluded.value", (key, value, now))


def describe_change(key: str, before: Mapping[str, Any] | None, after: Mapping[str, Any]) -> list[str]:
    """What differs between two versions of a document, in plain words.  The check catalog is named by its checks and never shown with its programs or arguments."""
    before = before or {}
    lines: list[str] = []
    if key == POLICIES:
        old_profiles, new_profiles = before.get("profiles") or {}, after.get("profiles") or {}
        for name in sorted(set(new_profiles) - set(old_profiles)):
            lines.append(f"Profile {name} was added.")
        for name in sorted(set(old_profiles) - set(new_profiles)):
            lines.append(f"Profile {name} was removed.")
        for name in sorted(set(old_profiles) & set(new_profiles)):
            old, new = old_profiles[name], new_profiles[name]
            if isinstance(old, Mapping) and isinstance(new, Mapping):
                lines.extend(f"Profile {name}: {line}" for line in _flag_lines({key: value for key, value in old.items() if key != GATE_KEY}, {key: value for key, value in new.items() if key != GATE_KEY}, ""))
                was_gate, now_gate = policy_rules.gate_of(old.get(GATE_KEY)), policy_rules.gate_of(new.get(GATE_KEY))
                if was_gate != now_gate:
                    lines.append(f"Profile {name}: assessment gate {policy_rules.gate_words(was_gate)} → {policy_rules.gate_words(now_gate)}.")
            else:
                for flag in sorted(set(old) | set(new)):
                    if old.get(flag) != new.get(flag):
                        lines.append(f"Profile {name}: {flag} {_show(old.get(flag))} → {_show(new.get(flag))}.")
        old_ops, new_ops = before.get(CATALOG_KEY) or {}, after.get(CATALOG_KEY) or {}
        for name in sorted(set(new_ops) - set(old_ops)):
            lines.append(f"Operating profile {name} was added.")
        for name in sorted(set(old_ops) - set(new_ops)):
            lines.append(f"Operating profile {name} was removed.")
        for name in sorted(set(old_ops) & set(new_ops)):
            lines.extend(f"Operating profile {name}: {line}" for line in _entry_lines(old_ops[name], new_ops[name]))
        if before.get("check_catalog") != after.get("check_catalog"):
            old_checks = ((before.get("check_catalog") or {}).get("checks")) or {}
            new_checks = ((after.get("check_catalog") or {}).get("checks")) or {}
            parts = []
            if set(new_checks) - set(old_checks):
                parts.append("added: " + ", ".join(sorted(set(new_checks) - set(old_checks))))
            if set(old_checks) - set(new_checks):
                parts.append("removed: " + ", ".join(sorted(set(old_checks) - set(new_checks))))
            changed = sorted(name for name in set(old_checks) & set(new_checks) if old_checks[name] != new_checks[name])
            if changed:
                parts.append("changed: " + ", ".join(changed))
            lines.append("The check catalog changed" + (f" ({'; '.join(parts)})" if parts else "") + ". The commands themselves are not shown here.")
        if before.get("review_policies") != after.get("review_policies"):
            lines.append("The review policies changed.")
    elif key == RETRY:
        old_rules, new_rules = (explicit_rules(before) if before else None) or {}, explicit_rules(after) or {}
        for name in sorted(set(old_rules) | set(new_rules)):
            if old_rules.get(name) != new_rules.get(name):
                lines.append(f"Retry rule {name}: {_rule_words(old_rules.get(name))} → {_rule_words(new_rules.get(name))}.")
    else:
        old_pools = {pool["pool_id"]: pool for pool in before.get("pools") or []}
        new_pools = {pool["pool_id"]: pool for pool in after.get("pools") or []}
        for name in sorted(set(old_pools) | set(new_pools)):
            if old_pools.get(name) != new_pools.get(name):
                lines.append(f"Pool {name}: {_pool_words(old_pools.get(name))} → {_pool_words(new_pools.get(name))}.")
    return lines or ["No rule changed (only the version label)."]


def _show(value: Any) -> str:
    return "not set" if value is None else ("on" if value is True else "off" if value is False else str(value))


def _flag_lines(old: Mapping[str, Any], new: Mapping[str, Any], prefix: str, *, colon: bool = False, show: Any = _show) -> list[str]:
    """One line for each flag that differs, read under its neutral name (a rename alone is not a change).  A flag set under both spellings with different values
    is named as disagreeing with itself, with both spellings' values, never shown as the one value a reader would otherwise see (FC-37.9c)."""
    (old_flags, old_pairs), (new_flags, new_pairs) = neutral_flags(old), neutral_flags(new)
    old_raw = {neutral: (earlier, old[earlier], old[neutral]) for earlier, neutral in old_pairs}
    new_raw = {neutral: (earlier, new[earlier], new[neutral]) for earlier, neutral in new_pairs}

    def shown(flags: Mapping[str, Any], raw: Mapping[str, tuple[str, Any, Any]], flag: str) -> str:
        if flag in raw:
            earlier, earlier_value, value = raw[flag]
            return f"disagrees with itself ({earlier} {show(earlier_value)}, {flag} {show(value)})"
        return show(flags.get(flag))

    lines = []
    for flag in sorted(set(old_flags) | set(new_flags)):
        if old_flags.get(flag) != new_flags.get(flag) or old_raw.get(flag) != new_raw.get(flag):
            line = f"{prefix}{flag}{':' if colon else ''} {shown(old_flags, old_raw, flag)} → {shown(new_flags, new_raw, flag)}."
            if flag in new_raw:
                line += f" It cannot be used until one of {new_raw[flag][0]} and {flag} is removed."
            lines.append(line)
    return lines


def _entry_lines(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    raw_old, raw_new = old, new
    old, new = neutral_operating(old)[0], neutral_operating(new)[0]          # a rename alone is not a change
    lines: list[str] = []
    for section in sorted(set(old) | set(new)):
        if section in {"requirements", "permissions"} and isinstance(raw_old.get(section, {}), Mapping) and isinstance(raw_new.get(section, {}), Mapping):
            lines.extend(_flag_lines(raw_old.get(section) or {}, raw_new.get(section) or {}, f"{section} ", colon=True, show=_show_value))
            continue
        if old.get(section) == new.get(section) or section in {"version"}:
            continue
        old_value, new_value = old.get(section), new.get(section)
        if isinstance(old_value, dict) or isinstance(new_value, dict):
            old_value, new_value = old_value or {}, new_value or {}
            for name in sorted(set(old_value) | set(new_value)):
                if old_value.get(name) != new_value.get(name):
                    lines.append(f"{section} {name}: {_show_value(old_value.get(name))} → {_show_value(new_value.get(name))}.")
        else:
            lines.append(f"{section}: {_show_value(old_value)} → {_show_value(new_value)}.")
    return lines


def _show_value(value: Any) -> str:
    if value is None:
        return "not set"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value) or "nothing"
    if isinstance(value, dict):
        return ", ".join(f"{name} {_show_value(item)}" for name, item in sorted(value.items()))
    return _show(value)


def _rule_words(rule: Mapping[str, Any] | None) -> str:
    if rule is None:
        return "none"
    delays = rule.get("delays_seconds") or []
    return f"{rule.get('action')} up to {rule.get('max_retries')} time(s)" + (f", waiting {', '.join(str(item) for item in delays)} seconds" if delays else "")


def _pool_words(pool: Mapping[str, Any] | None) -> str:
    if pool is None:
        return "none"
    selector = ", ".join(f"{name} {'/'.join(str(item) for item in values)}" for name, values in sorted((pool.get("selector") or {}).items())) or "everything"
    grouped = ", counted per " + ", ".join(str(item) for item in pool["group_by"]) if pool.get("group_by") else ""
    unknown = f", unknown values: {pool['on_unknown']}" if pool.get("on_unknown") else ""
    unit = pool.get("unit", "slots")
    return f"{pool.get('limit')} {'slot' if pool.get('limit') == 1 and unit == 'slots' else unit} for {selector}{grouped}{unknown}"


class PolicyStore:
    """Read, validate and change the stored documents.  Every change is one version, one projection and one audit row, in one transaction."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))

    # ---- reading
    def heads(self, connection: Any | None = None) -> dict[str, int]:
        rows = self.db.query("SELECT doc_key,MAX(version) FROM policy_document_versions GROUP BY doc_key", connection=connection)
        return {str(row[0]): int(row[1]) for row in rows}

    def head(self, key: str, connection: Any | None = None) -> int:
        return self.heads(connection).get(key, 0)

    def current(self, key: str, connection: Any | None = None) -> Current | None:
        rows = self.db.query(f"SELECT {COLUMNS} FROM policy_document_versions WHERE doc_key=? ORDER BY version DESC LIMIT 1", (key,), connection=connection)
        return None if not rows else _row_current(rows[0])

    def require(self, key: str, connection: Any | None = None) -> Current:
        found = self.current(key, connection)
        if found is None:
            raise PolicyStoreError(f"{WORDS[key].capitalize()} have not been imported into the controller yet. Start the controller once (forgecommand serve), or run: forgecommand policy import "
                                   f"{FILE_WORDS[key]}")
        return found

    def history(self, key: str, limit: int = 20) -> list[dict[str, Any]]:
        """The newest versions first, each with who, when, why, how it arrived and what it changed from the one before (never a check's program)."""
        limit = max(1, min(int(limit), MAX_HISTORY))
        rows = self.db.query(f"SELECT {COLUMNS} FROM policy_document_versions WHERE doc_key=? ORDER BY version DESC LIMIT ?", (key, limit + 1))
        records = [_row_current(row) for row in rows]
        items = []
        for index, record in enumerate(records[:limit]):
            earlier = records[index + 1] if index + 1 < len(records) else None
            items.append({**record.public(), "based_on": record.based_on, "changes": describe_change(key, None if earlier is None else earlier.document, record.document)
                          if earlier is not None else [self._first_version_words(record)]})
        return items

    @staticmethod
    def _first_version_words(record: Any) -> str:
        """What the first version of a document was: the file as it was, or (when there was no file to import) the built-in default (Stage 17b.3b, backlog from the 17b.3a install)."""
        if record.source != "first-start":
            return "The first version."
        if "built-in default" in str(getattr(record, "reason", "")):
            return "The first version: the built-in default (there was no file to import)."
        return "The first version: imported from the file as it was."

    # ---- changing
    def record(self, key: str, document: Mapping[str, Any], *, based_on: int, source: str, actor: str, reason: str, connection: Any,
               strict: bool = True, details: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Append a new version in the caller's open write transaction.  Refuses an outdated ``based_on`` and (when ``strict``) a document that is not valid."""
        if key not in DOCUMENT_KEYS or source not in SOURCES:
            raise PolicyStoreError("That is not a policy document or a known way of changing one. Nothing was changed.")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise PolicyInvalid(f"Say which version of {WORDS[key]} you looked at (based_on). Look at them again. Nothing was changed.")
        connection.row_factory = sqlite3.Row
        head = connection.execute("SELECT MAX(version) FROM policy_document_versions WHERE doc_key=?", (key,)).fetchone()[0] or 0
        if head != based_on:
            raise PolicyOutdated(OUTDATED.format(words=WORDS[key]) + " Nothing was changed.")
        if not isinstance(document, Mapping):
            validate(key, document)                  # (says in plain words that a document is an object; never stored)
        document = json.loads(encode(document))      # a private copy that is exactly what will be stored
        current = current_on(connection, key) if head else None
        version = head + 1
        if key != CAPACITY and source != "first-start":
            # The label the audit trail and the retry decisions name is the controller's own version after the first start ("controller-N"); the first start keeps the file's label.
            if current is not None and digest_of({**document, "version": current.document.get("version")}) == current.digest:
                return {"key": key, "version": head, "was_version": head, "unchanged": True, "digest": current.digest}
            document["version"] = f"controller-{version}"
        if strict:
            validate(key, document)
        digest = digest_of(document)
        if current is not None and current.digest == digest:
            return {"key": key, "version": head, "was_version": head, "unchanged": True, "digest": digest}
        text = encode(document)
        if len(text.encode("utf-8")) > MAX_DOCUMENT_BYTES:
            raise PolicyInvalid(f"{WORDS[key].capitalize()} would be larger than {MAX_DOCUMENT_BYTES // 1024} KiB, which is not kept. Nothing was changed.")
        now = now_text(self._clock)
        reason = (reason or "changed").strip()[:300] or "changed"
        try:
            connection.execute("INSERT INTO policy_document_versions(doc_key,version,document_json,document_digest,based_on,source,changed_at,changed_by,reason) VALUES(?,?,?,?,?,?,?,?,?)",
                               (key, version, text, digest, head, source, now, actor[:128], reason))
        except sqlite3.IntegrityError as exc:
            if "UNIQUE constraint failed" in str(exc) or "PRIMARY KEY" in str(exc):
                raise PolicyOutdated(OUTDATED.format(words=WORDS[key]) + " Nothing was changed.") from None
            raise PolicyStoreError(f"{WORDS[key].capitalize()} could not be stored ({exc}). Nothing was changed.") from None
        policy_version = str(document.get("version", "unknown")) if key != CAPACITY else str(document.get("policy_id", "capacity"))
        if key == POLICIES:
            project_profiles(connection, document, now)
            _metadata(connection, "policy_version", policy_version, now)
        elif key == RETRY:
            _metadata(connection, "retry_policy_version", policy_version, now)
        elif source != "first-start":      # (the first start's activation is recorded by the controller's own sync, with the label of where the document came from)
            activate_capacity(self.db, connection, document, digest=digest, source="file" if source == "import" else "controller", reason=reason, actor=actor, now=now, record_audit=False)
        changes = describe_change(key, None if current is None else current.document, document)
        self.db.audit(connection, actor=actor, event_type="POLICY_VERSION_RECORDED", reason=reason, controller_version=__version__, policy_version=POLICY,
                      details={"document": key, "version": version, "was_version": head, "digest": digest, "source": source, "changes": changes[:20], **dict(details or {})})
        if key == CAPACITY and source != "first-start":
            self.db.audit(connection, actor=actor, event_type="CAPACITY_POLICY_CHANGED", reason=reason, controller_version=__version__, policy_version=POLICY,
                          details={"version": version, "was_version": head, "digest": digest, "changes": changes[:20]})
        return {"key": key, "version": version, "was_version": head, "unchanged": False, "digest": digest, "changes": changes}

    def change(self, key: str, document: Mapping[str, Any], *, based_on: int, source: str, actor: str, reason: str) -> dict[str, Any]:
        with self.db.transaction() as connection:
            return self.record(key, document, based_on=based_on, source=source, actor=actor, reason=reason, connection=connection)

    # ---- first start
    def import_first_start(self, settings: Settings, *, actor: str = "controller") -> list[str]:
        """Import the files as version 1 of each document that has none yet.  The files are stored as they are (nothing widens on upgrade); a profile that cannot be used is
        refused where it is used, exactly as before, and is named in the audit row.  Safe to call on every start."""
        imported: list[str] = []
        for key in DOCUMENT_KEYS:
            if self.head(key) != 0:
                continue
            try:
                document = file_document(settings, key)
            except ConfigurationError:
                if key == CAPACITY:
                    continue         # an unusable capacity file keeps refusing new claims through the activation ledger, exactly as before; a corrected file is imported with policy import
                raise
            if key == POLICIES:
                PolicyEngine(document)           # (the same check the controller always made: an unsupported schema stops the start)
            elif key == RETRY:
                RetryPolicy(document)
            else:
                document = capacity_module.validate_policy(document)
            built_in = key == CAPACITY and not settings.root.joinpath(*capacity_module.POLICY_FILE).exists()
            problems = problems_of(key, document) if key != CAPACITY else []
            try:
                with self.db.transaction() as connection:
                    if connection.execute("SELECT 1 FROM policy_document_versions WHERE doc_key=?", (key,)).fetchone() is not None:
                        continue
                    self.record(key, document, based_on=0, source="first-start", actor=actor, strict=False, connection=connection,
                                reason=("the built-in default (no capacity policy file)" if built_in else f"imported from {FILE_WORDS[key]} as it was"),
                                details={"imported_from": FILE_WORDS[key] if not built_in else "built-in default", "problems": problems[:5]})
                imported.append(key)
            except PolicyOutdated:
                continue
        return imported


def activation_source(current: Current, *, file_exists: bool) -> str:
    """Which ``capacity_policy_activations.source`` label belongs to a stored capacity version."""
    if current.source == "first-start":
        return "file" if file_exists else "builtin-default"
    if current.source == "import":
        return "file"
    return "controller"


def activate_capacity(database: Any, connection: Any, document: Mapping[str, Any], *, digest: str, source: str, reason: str, actor: str, now: str, record_audit: bool) -> bool:
    """Record the capacity document as the one new claims are judged by (the append-only activation ledger), unless it already is.  True when a row was written."""
    last = connection.execute("SELECT policy_digest,state FROM capacity_policy_activations ORDER BY sequence_id DESC LIMIT 1").fetchone()
    if last is not None and last[0] == digest and last[1] == "VALID":
        return False
    connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                       (digest, "VALID", json.dumps(document, sort_keys=True), source, reason[:500], now, actor[:128]))
    if record_audit:
        database.audit(connection, actor=actor, event_type="CAPACITY_POLICY_ACTIVATED", reason=reason[:300], controller_version=__version__, policy_version=POLICY,
                       details={"policy_digest": digest, "state": "VALID", "source": source, "effect": "pools enforced for new claims"})
    return True
