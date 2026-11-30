"""Log event data model."""

from __future__ import annotations

import dataclasses
from datetime import datetime
from typing import Optional


@dataclasses.dataclass
class LogEvent:
    """Represents a single log event (one line or a multi-line stack trace)."""

    raw_lines: list[str]
    severity: str = "INFO"
    timestamp: Optional[datetime] = None
    logger: Optional[str] = None

    # Populated during analysis
    normalized: Optional[str] = None
    template: Optional[str] = None

    @property
    def text(self) -> str:
        return "\n".join(self.raw_lines)

    @property
    def first_line(self) -> str:
        return self.raw_lines[0] if self.raw_lines else ""

    def __len__(self) -> int:
        return len(self.raw_lines)


@dataclasses.dataclass
class TemplateGroup:
    """A group of log events that share the same template."""

    template: str
    events: list[LogEvent]
    severity: str = "INFO"

    # Computed
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    example: str = ""
    tags: list[str] = dataclasses.field(default_factory=list)
    priority_score: float = 0.0

    @property
    def count(self) -> int:
        return len(self.events)

    @property
    def sample(self) -> str:
        return self.events[0].text if self.events else ""

    def compute_stats(self) -> None:
        """Fill computed fields from event list."""
        if not self.events:
            return
        timestamps = [e.timestamp for e in self.events if e.timestamp]
        if timestamps:
            self.first_seen = min(timestamps)
            self.last_seen = max(timestamps)
        self.example = self.events[0].first_line
        self.severity = max(
            (e.severity for e in self.events),
            key=lambda s: _SEVERITY_RANK.get(s, 0),
        )


# Severity ranking (higher = more severe)
_SEVERITY_RANK = {
    "FATAL": 5,
    "PANIC": 5,
    "CRITICAL": 5,
    "ERROR": 4,
    "WARN": 3,
    "WARNING": 3,
    "INFO": 2,
    "DEBUG": 1,
    "TRACE": 0,
}


def severity_rank(severity: str) -> int:
    return _SEVERITY_RANK.get(severity.upper(), 0)