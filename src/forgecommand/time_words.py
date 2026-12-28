"""The one format for a time shown to a person on the command line, in the wizard and in controller sentences (issue row 79).

12-hour with AM or PM and the zone's abbreviation, in the system's own zone: ``Today 6:30 PM EST``, ``Yesterday 9:05 AM EST``, otherwise
``2026-11-02 9:05 AM EST``.  This is for display only: stored values, wire values, file names and ``--json`` output keep their own formats.
Pages have the same format in the browser's zone (``ForgeShell.when`` in ``templates/shell.js``).
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any


def words(value: Any, *, exact: bool = False, now: datetime | None = None) -> str:
    """``value`` (a datetime, or ISO 8601 text with a time of day) as a person reads it; one with no zone is UTC.  Anything else comes back as its own text.

    With ``exact`` the date is always written: for a sentence that is recorded, compared or read later, where "Today" would stop being true."""
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value)
        if len(text) < 16:      # a date alone is not a time of day
            return text
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return text
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    local = moment.astimezone()
    day = local.strftime("%Y-%m-%d")
    if not exact:
        today = (now or datetime.now(UTC)).astimezone().date()
        day = {today: "Today", today - timedelta(days=1): "Yesterday"}.get(local.date(), day)
    return f"{day} {local.hour % 12 or 12}:{local.minute:02d} {'AM' if local.hour < 12 else 'PM'} {local.strftime('%Z')}".rstrip()
