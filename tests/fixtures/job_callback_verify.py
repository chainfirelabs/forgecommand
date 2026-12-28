#!/usr/bin/env python3
"""A reference verifier for the job-completion callback of job contract v1, addendum 1 (FC-28).

It is the receiver's half of ``docs/contracts/job-contract-v1.md`` section 14.2, in one standard-library file that a receiver may copy.  It checks one delivery and returns a closed result;
what a receiver does next is the receiver's: **a callback is only a trigger to read** (build the read from your own configured base URL and the ``job_id``, never from ``result_url``), and a
delivery is never status and never evidence.

    verify(headers, body, secrets, now)        -> one of RESULTS
    SeenDeliveries().first_time(delivery_id, now)   -> True once per delivery id for 24 hours (a receiver deduplicates; delivery is at least once)

The rules it applies, which are the contract's receiver rules:

* ``X-ForgeCommand-Signature`` holds one or more ``sha256=<64 lower-case hex>`` values separated by commas (more than one while a secret is being rotated).  At least one must equal
  ``HMAC-SHA256(secret, timestamp + "." + body)`` for at least one of your secrets, compared in constant time.  The key is the secret exactly as it was shown (its 64 hex characters as ASCII);
  the signed bytes are the decimal timestamp, a full stop and the body exactly as received (never re-serialised).
* ``X-ForgeCommand-Timestamp`` is whole Unix seconds; a timestamp more than 5 minutes from ``now`` (in either direction) is refused.
* Headers are matched without regard to case.  Unknown event names are not an error here: ``event_of`` returns the name and the receiver ignores one it does not know.

Command line (exit 0 only when the delivery is valid)::

    python3 job_callback_verify.py --secret HEX [--secret HEX2] --now 1792000000 --header 'X-ForgeCommand-Timestamp: 1792000000' \\
        --header 'X-ForgeCommand-Signature: sha256=...' --body-file body.json
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
from typing import Mapping, Sequence

VALID, MISSING_HEADER, BAD_TIMESTAMP, STALE_TIMESTAMP, BAD_SIGNATURE, NO_SECRET = "valid", "missing_header", "bad_timestamp", "stale_timestamp", "bad_signature", "no_secret"
RESULTS = (VALID, MISSING_HEADER, BAD_TIMESTAMP, STALE_TIMESTAMP, BAD_SIGNATURE, NO_SECRET)
TOLERANCE_SECONDS = 300
RETENTION_SECONDS = 24 * 3600
TIMESTAMP = "x-forgecommand-timestamp"
SIGNATURE = "x-forgecommand-signature"
EVENT = "x-forgecommand-event"
DELIVERY = "x-forgecommand-delivery"
_TIMESTAMP = re.compile(r"^[0-9]{1,12}$")
_SIGNATURE = re.compile(r"^sha256=([0-9a-f]{64})$")


def _lower(headers: Mapping[str, str]) -> dict[str, str]:
    return {str(name).lower(): str(value).strip() for name, value in headers.items()}


def signature(secret: str, timestamp: int | str, body: bytes) -> str:
    """The header value for one secret."""
    return "sha256=" + hmac.new(secret.encode("ascii"), str(int(timestamp)).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


def verify(headers: Mapping[str, str], body: bytes, secrets: Sequence[str], now: float) -> str:
    """One of ``RESULTS``.  ``headers`` maps names to values (any case), ``body`` is the raw bytes as received, ``secrets`` the secrets you hold (more than one while you rotate), ``now`` Unix seconds."""
    seen = _lower(headers)
    if TIMESTAMP not in seen or SIGNATURE not in seen:
        return MISSING_HEADER
    if not _TIMESTAMP.fullmatch(seen[TIMESTAMP]):
        return BAD_TIMESTAMP
    if not secrets:
        return NO_SECRET
    sent = [item.strip() for item in seen[SIGNATURE].split(",")]
    if not 1 <= len(sent) <= 8:
        return BAD_SIGNATURE
    stamp = int(seen[TIMESTAMP])
    matched = False
    for secret in secrets:      # (every pair is compared, so the time taken does not say which one matched)
        wanted = hmac.new(secret.encode("ascii"), str(stamp).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
        for item in sent:
            found = _SIGNATURE.fullmatch(item)
            matched |= bool(found) and hmac.compare_digest(found.group(1), wanted)
    if not matched:
        return BAD_SIGNATURE
    return STALE_TIMESTAMP if abs(float(now) - stamp) > TOLERANCE_SECONDS else VALID


def event_of(headers: Mapping[str, str]) -> str | None:
    """The event name of a delivery (a receiver ignores a name it does not know), or ``None``."""
    return _lower(headers).get(EVENT)


def delivery_id_of(headers: Mapping[str, str]) -> str | None:
    return _lower(headers).get(DELIVERY)


class SeenDeliveries:
    """Delivery ids already handled, kept for at least 24 hours (delivery is at least once, so the same id can arrive again).  In memory; a receiver that restarts keeps its own store."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}

    def first_time(self, delivery_id: str, now: float) -> bool:
        for key in [key for key, when in self._seen.items() if now - when > RETENTION_SECONDS]:
            del self._seen[key]
        if delivery_id in self._seen:
            return False
        self._seen[delivery_id] = now
        return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the signature and timestamp of one job-completion callback delivery.")
    parser.add_argument("--secret", action="append", required=True, help="a signing secret you hold (repeat while rotating)")
    parser.add_argument("--now", type=float, required=True, help="the current time in Unix seconds")
    parser.add_argument("--header", action="append", default=[], help="'Name: value' of a header of the delivery (repeat)")
    parser.add_argument("--body-file", required=True, help="a file holding the body exactly as received")
    args = parser.parse_args(argv)
    headers = {}
    for item in args.header:
        name, _, value = item.partition(":")
        headers[name.strip()] = value.strip()
    with open(args.body_file, "rb") as stream:
        body = stream.read()
    result = verify(headers, body, args.secret, args.now)
    print(json.dumps({"result": result, "event": event_of(headers), "delivery": delivery_id_of(headers)}, sort_keys=True))
    return 0 if result == VALID else 1


if __name__ == "__main__":
    sys.exit(main())
