"""The worker protocol's shared vocabulary: routes, limits, durations and body validation (Stage 18a).

A worker connects out to the controller over mutual TLS and speaks a small JSON protocol (``schemas/worker-protocol-v1.schema.json``).  Every duration here is relative: the
controller's clock is the only clock, and a worker never sends a time it expects the controller to believe.  Every body is bounded; artifacts carry a declared length, a sha256
and a cap.  Nothing a worker sends is trusted: it is evidence the controller's maintenance may act on.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib.resources import files
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from .errors import ConductorError
from .result_transfer import MAX_BUNDLE_BYTES as MAX_RESULT_BUNDLE_BYTES, MAX_PACKET_BYTES

PROTOCOL_VERSION = "1.0"
BASE_PATH = "/worker/v1"
AUTHORITY_PATH = f"{BASE_PATH}/ca"
ENROLL_PATH = f"{BASE_PATH}/enroll"
RENEW_PATH = f"{BASE_PATH}/renew"
REPORT_PATH = f"{BASE_PATH}/machine/report"
NEXT_PATH = f"{BASE_PATH}/jobs/next"
REDEEM_PATH = f"{BASE_PATH}/pod/redeem"
#: The only routes served without a client certificate: the authority certificate, enrollment, and a pod redeeming its credential (a pod has no certificate yet).
UNAUTHENTICATED_PATHS = frozenset({("GET", AUTHORITY_PATH), ("POST", ENROLL_PATH), ("POST", REDEEM_PATH)})

MAX_JSON_BODY_BYTES = 65_536
HEARTBEAT_SECONDS = 15
LEASE_SECONDS = 120                    # each heartbeat sets the lease to the controller's clock plus this
LONG_POLL_SECONDS = 25                 # about; a request that waits this long answers "no job"
ACCEPT_WINDOW_SECONDS = 300            # a granted job must be accepted (its inputs fetched and checked) within this
SILENT_MACHINE_SECONDS = 600           # ten minutes in RECONCILE_PENDING and the machine is declared silent (D-044)
REPORT_INTERVAL_SECONDS = 60
READINESS_VALID_SECONDS = 300          # how long a report counts as readiness evidence
READINESS_REFRESH_SECONDS = 150        # a new readiness observation is written at most this often while nothing changed
MAX_ACTIVITY_CHUNK_EVENTS = 64
MAX_INPUT_BUNDLE_BYTES = 512 * 1024 * 1024   # the base commit as a bundle shipped to a worker
MAX_DOCUMENT_BYTES = 40 * 1024 * 1024        # a request's documents shipped to a managed worker (25 MB of files, plus the encoding)
MAX_ARTIFACT_BYTES = {"packet": MAX_PACKET_BYTES, "bundle": MAX_RESULT_BUNDLE_BYTES, "partial": MAX_RESULT_BUNDLE_BYTES}
INPUT_NAMES = ("packet", "bundle", "documents", "skills", "folders")      # (RC-P0 named skills and folders; RC-S1 stages skills for a managed machine that reports the feature and RC-S2 places them; folders is still a name only)
ARTIFACT_NAMES = ("bundle", "packet", "partial")
TOOLS_PATH_SUFFIX = "tools"                  # RC-P0: POST {BASE_PATH}/jobs/<job>/tools, the tool relay (named only; no route serves it yet)
MAX_SKILLS_BYTES = 8 * 1024 * 1024           # the skills input, encoded: the controller refuses to send more (RC-S1) and the worker refuses to place more (RC-S2); a package holds at most 1 MiB, so about five full packages after base64
MAX_FOLDER_BYTES = 64 * 1024 * 1024 + 8 * (2 * 1024 * 1024 + 8)      # RC-F1: folder_snapshot.MAX_FOLDERS_INPUT_BYTES: 64 MiB of files for the step, plus a 2 MiB manifest and 8 bytes of framing for each of at most 8 grants
#: RC-P0: the feature words a machine report's facts and a pod report may list.  They are compatibility evidence only: a listed feature never authorizes anything by itself.
FEATURE_NAMES = ("skills", "folders", "tools")
#: The features this worker build implements and reports.  A slice adds each word with the code that honours it (RC-S2: ``skills``, placed by ``WorkCopy.place_skills``).
WORKER_FEATURES: tuple[str, ...] = ("skills",)
SNAPSHOT_STORAGE = ("memory", "disk")
SNAPSHOT_STATES = ("live", "held", "removing")
TOMBSTONE_OUTCOMES = ("removed", "never_placed")
MAX_SNAPSHOTS = 32
MAX_TOMBSTONES = 8
COMMANDS = ("cancel", "interrupt", "recover", "release")

# Listener limits (the worker listener is separate from the dashboard's listeners, and sized for a handful of machines).
MAX_LONG_PER_MACHINE_BASE = 2          # a machine may hold 2 x its approved concurrency + this many long requests (a wait for work, an input download, an artifact upload)
MAX_SHORT_PER_MACHINE = 4              # heartbeats, activity, reports, accepts, finishes and stop notices are short and always have room of their own
MAX_PRE_AUTH_PER_SOURCE = 4            # connections from one address that have not yet had a certificate accepted on a request (a certificate that only chains at the handshake does not count)
MAX_PRE_AUTH_TOTAL = 16                # all such connections; the rest of the 32 is kept for machines whose certificate the controller accepted
MAX_CANDIDATES = 4                     # FC-37.7c: connections admitted past the unauthenticated counts, out of the reserved share, to vet a certificate holder (one per candidate network)
CANDIDATE_HANDSHAKE_SECONDS = 3        # a candidate must finish its handshake this fast, or it is closed and its network is barred
KNOWN_SOURCE_SECONDS = 600             # an address whose certificate the controller accepted on a request this recently may use the reserved share
MAX_CONNECTIONS_TOTAL = 32
MAX_UPLOADS_AT_ONCE = 8

_JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")


class ProtocolError(ConductorError):
    """A body that does not follow the protocol: refused, with the reason in plain words."""


@lru_cache(maxsize=1)
def _schema() -> dict[str, Any]:
    return json.loads(files(__package__).joinpath("schemas", "worker-protocol-v1.schema.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def _validator(name: str) -> Draft202012Validator:
    schema = _schema()
    if name not in schema["$defs"]:
        raise KeyError(name)
    return Draft202012Validator({"$ref": f"#/$defs/{name}", "$defs": schema["$defs"]})


def validate(name: str, value: Any) -> Any:
    """Check ``value`` against the named body definition; raise ``ProtocolError`` in plain words (never the raw schema error) when it does not fit."""
    try:
        _validator(name).validate(value)
    except ValidationError as exc:
        where = ".".join(str(part) for part in exc.absolute_path) or "the body"
        raise ProtocolError(f"The {name} body is not valid at {where}.") from None
    return value


def parse_json_body(raw: bytes) -> Any:
    if len(raw) > MAX_JSON_BODY_BYTES:
        raise ProtocolError("The request body is larger than the protocol allows.")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ProtocolError("The request body is not valid JSON.") from exc


def job_id_ok(value: object) -> bool:
    return isinstance(value, str) and _JOB_ID.fullmatch(value) is not None
