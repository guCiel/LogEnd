"""Log reader interfaces and implementations."""

from __future__ import annotations

import re
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator, Optional


class LogReader(ABC):
    """Abstract base for log readers."""

    @abstractmethod
    def read_lines(self) -> Iterator[str]:
        """Yield lines from the log source."""
        ...


class FileReader(LogReader):
    """Reads lines from one or more files."""

    def __init__(self, paths: list[Path], encoding: str = "utf-8") -> None:
        self.paths = paths
        self.encoding = encoding

    def read_lines(self) -> Iterator[str]:
        for path in self.paths:
            with open(path, "r", encoding=self.encoding) as f:
                yield from f


class StdinReader(LogReader):
    """Reads lines from standard input."""

    def read_lines(self) -> Iterator[str]:
        yield from sys.stdin


# ── Content-based format detection ──────────────────────────────────────────

_RE_APACHE_LOG = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\['
    r'\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]\s+"'
)
_RE_GLOG_LINE = re.compile(r'^[IWEF]\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+\S+\.\w+:\d+\]')
_RE_LOGFMT_LINE = re.compile(r'^(?:level|severity|msg|message|ts|time|@timestamp)\s*=\s*', re.IGNORECASE)
_RE_SYSLOG_PRI = re.compile(r'^<\d{1,3}>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+')
_RE_JSON_LINE = re.compile(r'^\s*[\{\[]')


def _sample_lines(path: Path, n: int = 5) -> list[str]:
    """Read first N non-empty, non-comment lines from a file for format detection."""
    lines: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if len(lines) < n:
                    lines.append(line)
                if len(lines) >= n:
                    break
    except Exception:
        pass
    return lines


def detect_format(path: Path, lines: Optional[list[str]] = None) -> str:
    """Detect log format from file extension or content sample.

    Returns one of: "json", "logfmt", "apache", "glog", "syslog", "plain".
    """
    ext = path.suffix.lower()
    if ext in (".json", ".jsonl", ".ndjson"):
        return "json"

    if lines is None:
        lines = _sample_lines(path)

    if not lines:
        return "plain"

    scores: dict[str, int] = {}

    for line in lines:
        if _RE_JSON_LINE.match(line):
            try:
                import json
                json.loads(line)
                scores["json"] = scores.get("json", 0) + 2
            except (json.JSONDecodeError, ValueError):
                pass

        if _RE_APACHE_LOG.match(line):
            scores["apache"] = scores.get("apache", 0) + 3

        if _RE_GLOG_LINE.match(line):
            scores["glog"] = scores.get("glog", 0) + 3

        if _RE_LOGFMT_LINE.match(line):
            scores["logfmt"] = scores.get("logfmt", 0) + 3

        if _RE_SYSLOG_PRI.match(line):
            scores["syslog"] = scores.get("syslog", 0) + 3

        # Plain syslog without PRI
        if re.match(r'^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+', line):
            if "syslog" not in scores:  # lower weight for format without PRI
                scores["syslog"] = scores.get("syslog", 0) + 1

    if not scores:
        return "plain"

    winner = max(scores, key=scores.get)
    return winner


def detect_format_stdin(sample_lines: list[str]) -> str:
    """Detect format from stdin content (no file extension available)."""
    if not sample_lines:
        return "plain"

    scores: dict[str, int] = {}

    for line in sample_lines:
        if _RE_JSON_LINE.match(line):
            try:
                import json
                json.loads(line)
                scores["json"] = scores.get("json", 0) + 2
            except (json.JSONDecodeError, ValueError):
                pass

        if _RE_APACHE_LOG.match(line):
            scores["apache"] = scores.get("apache", 0) + 3

        if _RE_GLOG_LINE.match(line):
            scores["glog"] = scores.get("glog", 0) + 3

        if _RE_LOGFMT_LINE.match(line):
            scores["logfmt"] = scores.get("logfmt", 0) + 3

        if re.match(r'^<\d{1,3}>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+', line):
            scores["syslog"] = scores.get("syslog", 0) + 3

        if re.match(r'^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+', line):
            scores["syslog"] = scores.get("syslog", 0) + 1

    if not scores:
        return "plain"

    winner = max(scores, key=scores.get)
    return winner