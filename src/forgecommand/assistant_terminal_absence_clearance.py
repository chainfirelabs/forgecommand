"""Append-only absence proof for a bound process with a durable terminal."""
from __future__ import annotations

import re
from contextlib import nullcontext
from typing import Any, Mapping

from .adapter_ledger import _aware, _digest, _id, _payload, _text
from .database import Database, utc_now
from .environment_contracts import canonical_json_bytes, payload_sha256
from .errors import ConfigurationError

_BOOT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TICKS = re.compile(r"^[0-9]{1,32}$")
_FIELDS = {
    "schema_version", "clearance_id", "invocation_id", "invocation_digest",
    "process_binding_id", "process_binding_digest", "assistant_terminal_event_id",
    "assistant_terminal_event_digest", "pid", "boot_id", "process_start_ticks",
    "process_group_id", "executable_path", "executable_digest", "observation_state",
    "observation_policy_digest", "observed_at",
}
_POLICY = {
    "accepted_state": "ABSENT",
    "eligible_terminal_events": ["CANCELED", "CLARIFICATION", "FAILED", "SUCCEEDED"],
    "identity": "pid+boot-id+start-ticks+pgid+executable-path+digest",
    "reader": "linux-procfs-double-sample-v1",
    "signals_allowed": False,
}
TERMINAL_ABSENCE_CLEARANCE_POLICY_DIGEST = payload_sha256(_POLICY)


class AssistantTerminalAbsenceClearanceLedger:
    """Validate and append exact terminal-process absence evidence."""

    def __init__(self, database: Database):
        self.db = database

    @staticmethod
    def validate(body: Mapping[str, Any]) -> dict[str, Any]:
        p = _payload(dict(body), _FIELDS)
        if p["schema_version"] != "1.0" or p["observation_state"] != "ABSENT":
            raise ConfigurationError("assistant terminal absence clearance schema is invalid")
        for name in ("clearance_id", "invocation_id", "process_binding_id", "assistant_terminal_event_id"):
            _id(p[name], name)
        for name in ("invocation_digest", "process_binding_digest", "assistant_terminal_event_digest", "executable_digest", "observation_policy_digest"):
            _digest(p[name], name)
        if p["observation_policy_digest"] != TERMINAL_ABSENCE_CLEARANCE_POLICY_DIGEST:
            raise ConfigurationError("assistant terminal absence clearance policy is invalid")
        if isinstance(p["pid"], bool) or not isinstance(p["pid"], int) or not 1 <= p["pid"] <= 2_147_483_647:
            raise ConfigurationError("assistant terminal absence clearance pid is invalid")
        if p["process_group_id"] != p["pid"]:
            raise ConfigurationError("assistant terminal absence clearance process group is invalid")
        if not isinstance(p["boot_id"], str) or not _BOOT.fullmatch(p["boot_id"]):
            raise ConfigurationError("assistant terminal absence clearance boot id is invalid")
        if not isinstance(p["process_start_ticks"], str) or not _TICKS.fullmatch(p["process_start_ticks"]):
            raise ConfigurationError("assistant terminal absence clearance start ticks are invalid")
        if (not isinstance(p["executable_path"], str) or not p["executable_path"].startswith("/")
                or "\x00" in p["executable_path"] or len(p["executable_path"].encode()) > 4096):
            raise ConfigurationError("assistant terminal absence clearance executable path is invalid")
        _aware(p["observed_at"], "observed_at")
        return p

    @staticmethod
    def _validate_against_ledger(connection: Any, p: Mapping[str, Any]) -> None:
        binding = connection.execute(
            "SELECT * FROM assistant_process_bindings WHERE process_binding_id=? AND payload_sha256=?",
            (p["process_binding_id"], p["process_binding_digest"]),
        ).fetchone()
        exact = ("invocation_id", "invocation_digest", "pid", "boot_id", "process_start_ticks", "process_group_id", "executable_path", "executable_digest")
        if binding is None or any(binding[name] != p[name] for name in exact):
            raise ConfigurationError("assistant terminal absence clearance process binding is invalid")
        terminal = connection.execute(
            "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? AND event_id=? AND payload_sha256=?",
            (p["invocation_id"], p["assistant_terminal_event_id"], p["assistant_terminal_event_digest"]),
        ).fetchone()
        if terminal is None or terminal["event_type"] not in {"SUCCEEDED", "CLARIFICATION", "FAILED", "CANCELED"}:
            raise ConfigurationError("assistant terminal absence clearance terminal evidence is invalid")

    def append(self, body: Mapping[str, Any], *, actor: str, reason: str, connection: Any | None = None) -> str:
        p = self.validate(body); digest = payload_sha256(p); rendered = canonical_json_bytes(p).decode("utf-8")
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as current:
            old = current.execute("SELECT payload_sha256,payload_json FROM assistant_terminal_absence_clearances WHERE clearance_id=?", (p["clearance_id"],)).fetchone()
            if old is not None:
                if (old["payload_sha256"], old["payload_json"]) != (digest, rendered):
                    raise ConfigurationError("assistant terminal absence clearance immutable replay conflict")
                return digest
            if current.execute("SELECT 1 FROM assistant_terminal_absence_clearances WHERE invocation_id=? OR process_binding_id=?", (p["invocation_id"], p["process_binding_id"])).fetchone() is not None:
                raise ConfigurationError("assistant terminal absence clearance identity already exists")
            self._validate_against_ledger(current, p)
            columns = sorted(_FIELDS - {"schema_version", "clearance_id"})
            names = ["clearance_id", "payload_sha256", "payload_json", *columns, "recorded_at", "recorded_by", "reason"]
            values = [p["clearance_id"], digest, rendered, *(p[name] for name in columns), utc_now(), _id(actor, "actor"), _text(reason, "reason")]
            current.execute(f"INSERT INTO assistant_terminal_absence_clearances({','.join(names)}) VALUES({','.join('?' for _ in names)})", values)
            return digest

    @classmethod
    def replay_row(cls, connection: Any, row: Mapping[str, Any]) -> None:
        import json
        try: p = cls.validate(json.loads(row["payload_json"]))
        except Exception as exc: raise ConfigurationError("schema-30 terminal absence clearance cannot replay") from exc
        if (row["payload_json"] != canonical_json_bytes(p).decode("utf-8") or row["payload_sha256"] != payload_sha256(p)
                or any(row[name] != p[name] for name in _FIELDS if name != "schema_version")):
            raise ConfigurationError("schema-30 terminal absence clearance canonical replay failed")
        try: cls._validate_against_ledger(connection, p)
        except Exception as exc: raise ConfigurationError("schema-30 terminal absence clearance semantic replay failed") from exc
