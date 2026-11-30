"""Multi-line event splitting and severity detection."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Iterator, Optional

from loglens.parser.event import LogEvent, severity_rank

# Common timestamp patterns for log splitting
_TIMESTAMP_PATTERNS = [
    # ISO-like: 2026-07-09T10:00:01
    re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"),
    # Std: 2026-07-09 10:00:01
    re.compile(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}"),
    # Syslog: Jul  9 10:00:01
    re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"),
    # Bracketed: [2026-07-09 10:00:01]
    re.compile(r"^\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\]"),
    # Apache/Nginx: [09/Jul/2026:10:00:01 +0800]
    re.compile(r"^\[\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]"),
    # Glog: I0709 10:00:01.123456
    re.compile(r"^[IWEF]\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+"),
]

# Lines that indicate a continuation of the previous event
_CONTINUATION_PATTERNS = [
    # Stack trace frames
    re.compile(r"^\s+at\s+"),                     # Java/JS stack
    re.compile(r"^\s+File\s+\""),                  # Python traceback frame
    re.compile(r"^\s+\.\.\.\s+\d+\s+more"),        # Java "more" lines
    re.compile(r"^\s+by\s+"),                       # Caused by
    re.compile(r"^\s{2,}\S"),                       # Indented continuation
    # Go panic
    re.compile(r"^panic:\s"),
    re.compile(r"^goroutine\s+\d+\s+\["),
    re.compile(r"^\s+/"),
]


def _try_parse_timestamp(line: str) -> Optional[datetime]:
    """Try to extract a timestamp from the beginning of a line."""
    for pattern in _TIMESTAMP_PATTERNS:
        match = pattern.match(line)
        if match:
            ts_str = match.group(0).strip("[]")
            for fmt in (
                "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S,%f",
                "%d/%b/%Y:%H:%M:%S %z",
            ):
                try:
                    dt = datetime.strptime(ts_str, fmt)
                    # Convert tz-aware to naive for consistent comparison
                    if dt.tzinfo is not None:
                        dt = dt.replace(tzinfo=None)
                    return dt
                except ValueError:
                    continue
            # Syslog format "Jul  9 10:00:01" — prepend year
            syslog_match = re.match(r'^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})$', ts_str)
            if syslog_match:
                try:
                    from datetime import date as dt_date
                    year = dt_date.today().year
                    dt = datetime.strptime(f"{year} {syslog_match.group(1)}", "%Y %b %d %H:%M:%S")
                    return dt
                except ValueError:
                    pass
            # Glog format: "I0709 10:00:01.123456" -> need to reconstruct
            if re.match(r'^[IWEF]\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+', match.group(0)):
                # Extract month/day from Glog: e.g., I0709 means July 9
                glog_match = re.match(r'^[IWEF](\d{2})(\d{2})\s+(\d{2}:\d{2}:\d{2})', match.group(0))
                if glog_match:
                    try:
                        month, day, time_part = glog_match.groups()
                        # Use current year (Glog doesn't include year)
                        from datetime import date as dt_date
                        year = dt_date.today().year
                        return datetime.strptime(f"{year}{month}{day} {time_part}", "%Y%m%d %H:%M:%S")
                    except ValueError:
                        pass
    return None


def _detect_severity(line: str) -> str:
    """Detect log severity level from a line."""
    # Check common log level patterns
    upper = line.upper()
    for level, keywords in [
        ("FATAL", ["FATAL", " FATAL "]),
        ("PANIC", ["PANIC", " PANIC "]),
        ("ERROR", ["ERROR", " ERR "]),
        ("WARN", ["WARN", "WARNING", " WARN ", " WARNING "]),
        ("INFO", ["INFO", " INFO "]),
        ("DEBUG", ["DEBUG", " DEBUG "]),
        ("TRACE", ["TRACE", " TRACE "]),
    ]:
        for kw in keywords:
            if kw in upper:
                return level

    # Heuristic: stack traces and panic are ERROR
    if re.search(r"^(Traceback|panic:|Error:|Exception)", line):
        return "ERROR"

    return "INFO"


def is_stack_trace_start(line: str) -> bool:
    """Check if a line starts a stack trace."""
    return bool(
        re.match(r"^Traceback\s+\(most recent call last\)", line)
        or re.match(r"^panic:\s", line)
        or re.match(r"^Error:\s", line)
    )


def is_stack_trace_line(line: str) -> bool:
    """Check if a line is part of a stack trace (continuation or frame)."""
    if not line:
        return False
    for pattern in _CONTINUATION_PATTERNS:
        if pattern.match(line):
            return True
    return False


def split_events(lines: Iterator[str], format: str = "plain") -> Iterator[LogEvent]:
    """Split a stream of log lines into discrete LogEvents.

    Handles multi-line events like stack traces by detecting
    continuation lines that belong to the previous event.
    """
    buffer: list[str] = []
    severity = "INFO"
    timestamp: Optional[datetime] = None

    def flush() -> Optional[LogEvent]:
        nonlocal buffer, severity, timestamp
        if not buffer:
            return None
        event = LogEvent(
            raw_lines=buffer,
            severity=severity,
            timestamp=timestamp,
        )
        buffer = []
        severity = "INFO"
        timestamp = None
        return event

    for line in lines:
        stripped = line.rstrip("\n").rstrip("\r")
        # Skip completely empty lines at event boundaries
        if not stripped and not buffer:
            continue

        # Detect if this line starts a new event
        has_timestamp = _try_parse_timestamp(stripped) is not None
        is_new = has_timestamp or (not buffer)

        if is_new and buffer:
            # Check if buffer looks like a continuation of new line — heuristic:
            # if new line starts with a timestamp or a known log prefix, it's new
            event = flush()
            if event:
                yield event

        buffer.append(stripped)

        # Update metadata from first line
        if len(buffer) == 1:
            timestamp = _try_parse_timestamp(stripped) or timestamp
            severity = _detect_severity(stripped)

    # Flush remaining
    event = flush()
    if event:
        yield event


def split_events_simple(lines: Iterator[str]) -> Iterator[LogEvent]:
    """Simple single-line-per-event splitter (no multi-line merging)."""
    for line in lines:
        stripped = line.rstrip("\n").rstrip("\r")
        if not stripped:
            continue
        timestamp = _try_parse_timestamp(stripped)
        severity = _detect_severity(stripped)
        yield LogEvent(
            raw_lines=[stripped],
            severity=severity,
            timestamp=timestamp,
        )


def split_events_multiline(lines: Iterator[str]) -> Iterator[LogEvent]:
    """Smart multi-line splitter that groups stack traces.

    Rules:
    - A line starting with a timestamp starts a new event.
    - A line matching stack-trace continuation patterns belongs to the current event.
    - Python Traceback header starts a new event; subsequent indented lines are grouped.
    - Blank lines between events are skipped.
    """
    buffer: list[str] = []
    severity = "INFO"
    timestamp: Optional[datetime] = None
    in_traceback = False

    def flush() -> Optional[LogEvent]:
        nonlocal buffer, severity, timestamp, in_traceback
        if not buffer:
            return None
        event = LogEvent(
            raw_lines=buffer,
            severity=severity,
            timestamp=timestamp,
        )
        buffer = []
        severity = "INFO"
        timestamp = None
        in_traceback = False
        return event

    for raw_line in lines:
        line = raw_line.rstrip("\n").rstrip("\r")

        if not line:
            # Empty line inside a traceback: keep it (Python tracebacks have blank lines)
            if in_traceback and buffer:
                buffer.append("")
                continue
            # Otherwise, skip blank lines between events
            continue

        new_timestamp = _try_parse_timestamp(line)
        is_stack_start = (
            line.startswith("Traceback (most recent call last)")
            or line.startswith("panic:")
            or line.startswith("Error: ")
        )
        is_stack_cont = is_stack_trace_line(line) or in_traceback

        # Decide if this line starts a new event
        starts_new = False

        if new_timestamp is not None:
            # Timestamp-prefixed line is always a new event boundary
            starts_new = True
        elif is_stack_start:
            # Stack trace header starts a new event (flush previous)
            starts_new = True
            # in_traceback is set after flush below (flush resets it)
        elif buffer and not is_stack_cont:
            # No timestamp, no stack indicators — check severity keyword as boundary
            sev = _detect_severity(line)
            if sev != "INFO" and severity_rank(sev) > 2:
                # A new ERROR/WARN line without timestamp: heuristic boundary
                starts_new = True
            elif not is_stack_cont:
                # Regular line, not a continuation — treat as new if we have buffered content
                pass

        if starts_new and buffer:
            event = flush()
            if event:
                yield event

        buffer.append(line)

        if len(buffer) == 1:
            timestamp = new_timestamp or timestamp
            severity = _detect_severity(line)
            # Set traceback flag after flush (flush() resets it)
            if is_stack_start:
                in_traceback = True
            elif new_timestamp is not None:
                # Timestamped line that is not a stack start: reset traceback mode
                in_traceback = False
            if line.startswith("Traceback"):
                severity = "ERROR"
            elif line.startswith("panic:"):
                severity = "FATAL"

    event = flush()
    if event:
        yield event