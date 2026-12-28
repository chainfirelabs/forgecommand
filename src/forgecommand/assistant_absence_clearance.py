"""Append-only restart clearance for schema-28 terminal UNKNOWN evidence."""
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
    "process_binding_id", "process_binding_digest", "cancellation_id",
    "cancellation_event_id", "cancellation_event_digest",
    "assistant_terminal_event_id", "assistant_terminal_event_digest", "pid",
    "boot_id", "process_start_ticks", "process_group_id", "executable_path",
    "executable_digest", "observation_state", "observation_policy_digest",
    "observed_at",
}
_POLICY = {
    "accepted_state": "ABSENT",
    "identity": "pid+boot-id+start-ticks+pgid+executable-path+digest",
    "reader": "linux-procfs-double-sample-v1",
    "signals_allowed": False,
}
ABSENCE_CLEARANCE_POLICY_DIGEST = payload_sha256(_POLICY)


class AssistantAbsenceClearanceLedger:
    """Validate and append exact post-terminal process-absence evidence."""

    def __init__(self, database: Database):
        self.db = database

    @staticmethod
    def validate(body: Mapping[str, Any]) -> dict[str, Any]:
        p = _payload(dict(body), _FIELDS)
        if p["schema_version"] != "1.0" or p["observation_state"] != "ABSENT":
            raise ConfigurationError("assistant absence clearance schema is invalid")
        for name in (
            "clearance_id", "invocation_id", "process_binding_id",
            "cancellation_id", "cancellation_event_id",
            "assistant_terminal_event_id",
        ):
            _id(p[name], name)
        for name in (
            "invocation_digest", "process_binding_digest",
            "cancellation_event_digest", "assistant_terminal_event_digest",
            "executable_digest", "observation_policy_digest",
        ):
            _digest(p[name], name)
        if p["observation_policy_digest"] != ABSENCE_CLEARANCE_POLICY_DIGEST:
            raise ConfigurationError("assistant absence clearance policy is invalid")
        if isinstance(p["pid"], bool) or not isinstance(p["pid"], int) or not 1 <= p["pid"] <= 2_147_483_647:
            raise ConfigurationError("assistant absence clearance pid is invalid")
        if p["process_group_id"] != p["pid"]:
            raise ConfigurationError("assistant absence clearance process group is invalid")
        if not isinstance(p["boot_id"], str) or not _BOOT.fullmatch(p["boot_id"]):
            raise ConfigurationError("assistant absence clearance boot id is invalid")
        if not isinstance(p["process_start_ticks"], str) or not _TICKS.fullmatch(p["process_start_ticks"]):
            raise ConfigurationError("assistant absence clearance start ticks are invalid")
        if (not isinstance(p["executable_path"], str) or not p["executable_path"].startswith("/")
                or "\x00" in p["executable_path"] or len(p["executable_path"].encode()) > 4096):
            raise ConfigurationError("assistant absence clearance executable path is invalid")
        _aware(p["observed_at"], "observed_at")
        return p

    @staticmethod
    def _validate_against_ledger(connection: Any, p: Mapping[str, Any]) -> None:
        binding = connection.execute(
            "SELECT * FROM assistant_process_bindings WHERE process_binding_id=? AND payload_sha256=?",
            (p["process_binding_id"], p["process_binding_digest"]),
        ).fetchone()
        exact_binding = (
            "invocation_id", "invocation_digest", "pid", "boot_id",
            "process_start_ticks", "process_group_id", "executable_path",
            "executable_digest",
        )
        if binding is None or any(binding[name] != p[name] for name in exact_binding):
            raise ConfigurationError("assistant absence clearance process binding is invalid")
        cancellation = connection.execute(
            "SELECT * FROM assistant_cancellation_events WHERE cancellation_id=? AND event_id=? AND payload_sha256=?",
            (p["cancellation_id"], p["cancellation_event_id"], p["cancellation_event_digest"]),
        ).fetchone()
        if (cancellation is None or cancellation["event_type"] != "UNKNOWN"
                or cancellation["stop_proven"] != 0
                or cancellation["invocation_id"] != p["invocation_id"]
                or cancellation["invocation_digest"] != p["invocation_digest"]
                or cancellation["process_binding_id"] != p["process_binding_id"]
                or cancellation["process_binding_digest"] != p["process_binding_digest"]
                or cancellation["assistant_terminal_event_id"] != p["assistant_terminal_event_id"]
                or cancellation["assistant_terminal_event_digest"] != p["assistant_terminal_event_digest"]):
            raise ConfigurationError("assistant absence clearance cancellation evidence is invalid")
        terminal = connection.execute(
            "SELECT event_type,failure_class FROM assistant_invocation_events WHERE invocation_id=? AND event_id=? AND payload_sha256=?",
            (p["invocation_id"], p["assistant_terminal_event_id"], p["assistant_terminal_event_digest"]),
        ).fetchone()
        if terminal is None or (terminal["event_type"], terminal["failure_class"]) != ("UNKNOWN", "UNKNOWN_FAILURE"):
            raise ConfigurationError("assistant absence clearance terminal evidence is invalid")

    def append(self, body: Mapping[str, Any], *, actor: str, reason: str, connection: Any | None = None) -> str:
        p = self.validate(body)
        digest = payload_sha256(p)
        rendered = canonical_json_bytes(p).decode("utf-8")
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as current:
            old = current.execute(
                "SELECT payload_sha256,payload_json FROM assistant_absence_clearances WHERE clearance_id=?",
                (p["clearance_id"],),
            ).fetchone()
            if old is not None:
                if (old["payload_sha256"], old["payload_json"]) != (digest, rendered):
                    raise ConfigurationError("assistant absence clearance immutable replay conflict")
                return digest
            if current.execute(
                "SELECT 1 FROM assistant_absence_clearances WHERE invocation_id=? OR process_binding_id=? OR cancellation_id=?",
                (p["invocation_id"], p["process_binding_id"], p["cancellation_id"]),
            ).fetchone() is not None:
                raise ConfigurationError("assistant absence clearance identity already exists")
            self._validate_against_ledger(current, p)
            columns = sorted(_FIELDS - {"schema_version", "clearance_id"})
            names = ["clearance_id", "payload_sha256", "payload_json", *columns, "recorded_at", "recorded_by", "reason"]
            values = [p["clearance_id"], digest, rendered, *(p[name] for name in columns), utc_now(), _id(actor, "actor"), _text(reason, "reason")]
            current.execute(
                f"INSERT INTO assistant_absence_clearances({','.join(names)}) VALUES({','.join('?' for _ in names)})",
                values,
            )
            return digest

    @classmethod
    def replay_row(cls, connection: Any, row: Mapping[str, Any]) -> None:
        import json
        try:
            p = cls.validate(json.loads(row["payload_json"]))
        except Exception as exc:
            raise ConfigurationError("schema-29 absence clearance cannot replay") from exc
        rendered = canonical_json_bytes(p).decode("utf-8")
        if (row["payload_json"] != rendered or row["payload_sha256"] != payload_sha256(p)
                or any(row[name] != p[name] for name in _FIELDS if name != "schema_version")):
            raise ConfigurationError("schema-29 absence clearance canonical replay failed")
        try:
            cls._validate_against_ledger(connection, p)
        except Exception as exc:
            raise ConfigurationError("schema-29 absence clearance semantic replay failed") from exc

    def replay(self) -> dict[str, int]:
        with self.db.transaction(immediate=False) as connection:
            Database._verify_assistant_absence_clearance_replay(connection)
            return {"assistant_absence_clearances": int(connection.execute("SELECT count(*) FROM assistant_absence_clearances").fetchone()[0])}
