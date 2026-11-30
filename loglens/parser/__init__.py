"""Log line parsing utilities — supports multiple mainstream log formats."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Iterator, Optional

from loglens.parser.event import LogEvent
from loglens.parser.splitter import (
    _detect_severity,
    _try_parse_timestamp,
    split_events,
    split_events_multiline,
)


# ── Plain Text ───────────────────────────────────────────────────────────────

def parse_plain(lines: Iterator[str], multiline: bool = True) -> Iterator[LogEvent]:
    """Parse plain text log lines into events."""
    splitter = split_events_multiline if multiline else split_events
    yield from splitter(lines)


# ── JSON / JSONL ─────────────────────────────────────────────────────────────

def parse_json(lines: Iterator[str]) -> Iterator[LogEvent]:
    """Parse JSON/JSONL log lines into events."""
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj: dict[str, Any] = json.loads(stripped)
        except json.JSONDecodeError:
            yield from parse_plain([stripped])
            continue

        msg = (
            obj.get("message")
            or obj.get("msg")
            or obj.get("@m")
            or obj.get("log")
            or str(obj)
        )
        severity = (
            obj.get("level", "").upper()
            or obj.get("severity", "").upper()
            or "INFO"
        )
        timestamp_str = obj.get("timestamp") or obj.get("time") or obj.get("@t") or ""
        timestamp = _parse_timestamp_str(str(timestamp_str)) if timestamp_str else None

        raw_lines = [str(msg)]
        yield LogEvent(
            raw_lines=raw_lines,
            severity=_validate_severity(severity),
            timestamp=timestamp,
        )


# ── Logfmt (key=value, Go ecosystem) ────────────────────────────────────────
# Examples:
#   level=error msg="payment timeout" user_id=123 order_id=999
#   ts=2026-07-09T10:00:01Z level=info msg="request started"

_RE_LOGFMT_KV = re.compile(r'''
    (\w+)                        # key
    =
    (?: "([^"\\]*(?:\\.[^"\\]*)*)"  # quoted value
       | (\S+)                   # or unquoted value
    )
''', re.VERBOSE)


def parse_logfmt(lines: Iterator[str]) -> Iterator[LogEvent]:
    """Parse logfmt (key=value) log lines into events."""
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        fields = _parse_logfmt_line(line)
        msg = (
            fields.get("msg")
            or fields.get("message")
            or fields.get("error")
            or line
        )
        severity = _validate_severity(
            fields.get("level", "").upper()
            or fields.get("severity", "").upper()
            or "INFO"
        )
        timestamp = _parse_timestamp_str(
            fields.get("ts")
            or fields.get("time")
            or fields.get("timestamp")
            or fields.get("@timestamp")
            or ""
        )
        logger = fields.get("logger") or fields.get("caller")

        yield LogEvent(
            raw_lines=[str(msg)],
            severity=severity,
            timestamp=timestamp,
            logger=logger,
        )


def _parse_logfmt_line(line: str) -> dict[str, str]:
    """Parse a single logfmt line into a dict of key-value pairs."""
    fields: dict[str, str] = {}
    for match in _RE_LOGFMT_KV.finditer(line):
        key = match.group(1)
        value = match.group(2) or match.group(3) or ""
        fields[key] = value
    return fields


# ── Apache / Nginx Combined Log Format ──────────────────────────────────────
# Examples:
#   192.0.2.1 - demo-user [10/Jul/2026:10:00:01 +0800] "GET /api HTTP/1.1" 200 1234
#   192.0.2.1 - - [10/Jul/2026:10:00:01 +0800] "GET /api HTTP/1.1" 200 1234 "https://..." "Mozilla/5.0"

_RE_APACHE_COMBINED = re.compile(
    r'^(\S+)\s+'                # 1: remote host (IP)
    r'(\S+)\s+'                 # 2: ident
    r'(\S+)\s+'                 # 3: auth user
    r'\[([^\]]+)\]\s+'          # 4: datetime [dd/MMM/yyyy:HH:mm:ss ZZZZ]
    r'"([^"]*)"\s+'             # 5: request line
    r'(\d{3})\s+'               # 6: status code
    r'(\d+|-)'                  # 7: bytes
    r'(?:\s+"([^"]*)")?'        # 8: referer (optional)
    r'(?:\s+"([^"]*)")?'        # 9: user agent (optional)
)


def parse_apache(lines: Iterator[str]) -> Iterator[LogEvent]:
    """Parse Apache/Nginx combined log format lines into events."""
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        match = _RE_APACHE_COMBINED.match(line)
        if not match:
            # Fallback to plain parsing
            yield from parse_plain([line])
            continue

        host = match.group(1)
        ident = match.group(2)
        auth_user = match.group(3)
        dt_str = match.group(4)
        request = match.group(5)
        status = match.group(6)
        bytes_sent = match.group(7)
        referer = match.group(8) or ""
        ua = match.group(9) or ""

        # Build a descriptive message
        parts = [f'"{request}"', status]
        msg = " ".join(parts)

        # Determine severity based on status code
        status_code = int(status)
        if status_code >= 500:
            severity = "ERROR"
        elif status_code >= 400:
            severity = "WARN"
        else:
            severity = "INFO"

        # Parse Apache date format and convert to offset-naive
        timestamp = None
        if dt_str:
            try:
                from datetime import timezone
                ts_aware = datetime.strptime(dt_str, "%d/%b/%Y:%H:%M:%S %z")
                timestamp = ts_aware.replace(tzinfo=None)
            except ValueError:
                pass

        yield LogEvent(
            raw_lines=[line],
            severity=severity,
            timestamp=timestamp,
        )


# ── Syslog (RFC 3164) ──────────────────────────────────────────────────────
# Examples:
#   <134>Jul  9 10:00:01 myhost myapp[123]: error: connection refused
#   Jul  9 10:00:01 myhost myapp: error: connection refused

_RE_SYSLOG_RFC3164 = re.compile(
    r'^'                                        # Start
    r'(?:<(\d{1,3})>)?'                          # 1: PRI (optional)
    r'([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'  # 2: timestamp
    r'(\S+)\s+'                                  # 3: hostname
    r'(\S+)'                                     # 4: appname
    r'(?:\[(\d+)\])?'                            # 5: PID (optional)
    r':\s*(.*)'                                  # 6: message
)


def parse_syslog(lines: Iterator[str]) -> Iterator[LogEvent]:
    """Parse syslog (RFC 3164) lines into events."""
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        match = _RE_SYSLOG_RFC3164.match(line)
        if not match:
            # Try plain syslog without hostname
            alt = re.match(
                r'^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
                r'(\S+)(?:\[(\d+)\])?:\s*(.*)',
                line,
            )
            if alt:
                ts_str, appname, pid, msg = alt.groups()
                hostname = "-"
            else:
                yield from parse_plain([line])
                continue
        else:
            pri, ts_str, hostname, appname_pid, pid, msg = match.groups()
            if appname_pid and not pid:
                pass  # appname doesn't have PID

        severity = _detect_severity(msg)

        # Parse syslog timestamp (inject current year to avoid Python 3.15 deprecation)
        timestamp = None
        if ts_str:
            try:
                from datetime import date as dt_date
                year = dt_date.today().year
                # Prepend year to avoid ambiguous date parsing in Python 3.15+
                ts = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
                timestamp = ts
            except ValueError:
                pass

        logger = appname_pid or ""

        yield LogEvent(
            raw_lines=[msg],
            severity=severity,
            timestamp=timestamp,
            logger=logger,
        )


# ── Glog / Kubernetes (used by K8s components) ─────────────────────────────
# Examples:
#   I0709 10:00:01.123456   12345 file.go:100] message here
#   E0709 10:00:02.654321   12345 controller.go:50] Failed to sync

_RE_GLOG = re.compile(
    r'^([IWEF])'                               # 1: severity char
    r'(\d{4})\s+'                              # 2: MMDD
    r'(\d{2}:\d{2}:\d{2}\.\d+)\s+'            # 3: time
    r'(\d+)\s+'                                # 4: thread/tid
    r'(\S+:\d+)\]\s*(.*)'                      # 5: file:line, 6: message
)

_SEVERITY_CHAR_MAP = {
    "I": "INFO",
    "W": "WARN",
    "E": "ERROR",
    "F": "FATAL",
}


def parse_glog(lines: Iterator[str]) -> Iterator[LogEvent]:
    """Parse glog/K8s log format lines into events."""
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        match = _RE_GLOG.match(line)
        if not match:
            # Fallback: try plain multi-line
            yield from parse_plain([line])
            continue

        sev_char, mmdd, time_str, tid, location, msg = match.groups()
        severity = _SEVERITY_CHAR_MAP.get(sev_char, "INFO")

        # Build timestamp from glog fields
        timestamp = None
        try:
            from datetime import date as dt_date
            today = dt_date.today()
            ts = datetime.strptime(f"{today.year}{mmdd} {time_str}", "%Y%m%d %H:%M:%S.%f")
            timestamp = ts
        except ValueError:
            pass

        logger = location

        yield LogEvent(
            raw_lines=[msg],
            severity=severity,
            timestamp=timestamp,
            logger=logger,
        )


# ── Helpers ─────────────────────────────────────────────────────────────────

_VALID_SEVERITIES = frozenset({
    "DEBUG", "INFO", "WARN", "WARNING", "ERROR",
    "FATAL", "PANIC", "CRITICAL", "TRACE",
})


def _validate_severity(sev: str) -> str:
    return sev if sev in _VALID_SEVERITIES else "INFO"


def _parse_timestamp_str(ts_str: str) -> Optional[datetime]:
    if not ts_str:
        return None
    cleaned = ts_str.rstrip("Z")
    for fmt in (
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
    ):
        try:
            return datetime.strptime(cleaned, fmt)
        except (ValueError, IndexError):
            continue
    return None


# ── Dynamic dispatch ────────────────────────────────────────────────────────

_PARSER_MAP: dict[str, Any] = {
    "plain": parse_plain,
    "json": parse_json,
    "logfmt": parse_logfmt,
    "apache": parse_apache,
    "syslog": parse_syslog,
    "glog": parse_glog,
}


def get_parser(format_name: str):
    """Get the parser function for a given format name."""
    return _PARSER_MAP.get(format_name, parse_plain)


def parse_dynamic(lines: Iterator[str], format_hint: str = "auto") -> Iterator[LogEvent]:
    """Parse lines using the specified format or auto-detect."""
    if format_hint == "auto":
        format_hint = "plain"  # caller should resolve "auto" before calling
    parser = get_parser(format_hint)
    yield from parser(lines)