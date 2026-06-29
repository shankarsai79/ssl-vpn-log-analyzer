from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable, List

from .models import LogEvent

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+"
    r"(?P<event_type>AUTH_FAILURE|AUTH_SUCCESS|SESSION_END|ACCESS_DENIED)\s+"
    r"user=(?P<user>\S+)\s+"
    r"ip=(?P<ip>\S+)\s+"
    r"country=(?P<country>\S+)"
    r"(?:\s+reason=(?P<reason>\S+))?"
    r"(?:\s+session=(?P<session>\S+))?"
    r"(?:\s+duration=(?P<duration>\d+))?"
    r"$"
)


def parse_timestamp(value: str) -> datetime:
    if value.endswith("Z"):
        value = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def parse_line(line: str) -> LogEvent:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        raise ValueError(f"Invalid log line: {line.strip()}")

    groups = match.groupdict()
    duration = groups.get("duration")

    return LogEvent(
        timestamp=parse_timestamp(groups["timestamp"]),
        event_type=groups["event_type"],
        user=groups["user"],
        ip=groups["ip"],
        country=groups["country"],
        reason=groups.get("reason"),
        session=groups.get("session"),
        duration_minutes=int(duration) if duration else None,
    )


def parse_lines(lines: Iterable[str]) -> List[LogEvent]:
    events: List[LogEvent] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        events.append(parse_line(line))
    return events


def parse_file(path: str) -> List[LogEvent]:
    with open(path, "r", encoding="utf-8") as file_handle:
        return parse_lines(file_handle)
