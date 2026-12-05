"""Parse the timestamp formats Jamf Pro actually returns."""

from __future__ import annotations

import re
from datetime import UTC, datetime

_OFFSET = re.compile(r"^(.*)([+-])(\d{2})(\d{2})$")


def parse_jamf_time(value: object) -> datetime | None:
    """Return an aware UTC datetime, or None when the value is empty or invalid.

    Jamf mixes ISO-8601 (``Z`` or ``+0000``) with Classic API strings such as
    ``2024-01-15 10:30:00``. Naive values are treated as UTC.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    match = _OFFSET.match(text)
    if match and "T" in match.group(1):
        text = f"{match.group(1)}{match.group(2)}{match.group(3)}:{match.group(4)}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def days_since(moment: datetime | None, now: datetime) -> int | None:
    """Whole days between ``moment`` and ``now``. Future check-ins count as zero."""
    if moment is None:
        return None
    if moment.tzinfo is None or now.tzinfo is None:
        raise ValueError("datetimes must be timezone-aware")
    delta = now - moment.astimezone(UTC)
    if delta.total_seconds() < 0:
        return 0
    return delta.days
