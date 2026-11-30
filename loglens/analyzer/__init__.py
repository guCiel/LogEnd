"""Analyzer — orchestrates reading, parsing, clustering, and ranking."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, Optional

from loglens.analyzer.cluster import cluster_events
from loglens.analyzer.ranker import rank_groups, tag_groups
from loglens.parser import parse_json, parse_plain
from loglens.parser.event import LogEvent, TemplateGroup
from loglens.reader import FileReader, StdinReader


class AnalysisResult:
    """Holds the full result of a log analysis."""

    def __init__(
        self,
        sources: list[str],
        total_events: int = 0,
        error_events: int = 0,
        groups: Optional[list[TemplateGroup]] = None,
    ):
        self.sources = sources
        self.total_events = total_events
        self.error_events = error_events
        self.groups = groups or []

    @property
    def group_count(self) -> int:
        return len(self.groups)

    @property
    def top_groups(self, n: int = 10) -> list[TemplateGroup]:
        return self.groups[:n]

    @property
    def noise_ratio(self) -> float:
        """Ratio of events accounted for by the top 3 groups."""
        if not self.total_events or not self.groups:
            return 0.0
        top3_count = sum(g.count for g in self.groups[:3])
        return round(top3_count / self.total_events, 4)


def analyze(
    paths: Optional[list[Path]] = None,
    format: str = "auto",
    stdin: bool = False,
    aggressive: bool = False,
) -> AnalysisResult:
    """Run full analysis pipeline.

    Args:
        paths: Log file paths to analyze.
        format: Log format hint: "auto", "plain", "json", "logfmt", "apache", "syslog", "glog".
        stdin: Read from stdin instead of files.
        aggressive: Use aggressive normalization.

    Returns:
        AnalysisResult with clustered and ranked groups.
    """
    # 1. Read
    if stdin:
        reader = StdinReader()
    elif paths:
        reader = FileReader(paths)
    else:
        raise ValueError("Either paths or stdin=True is required")

    # 2. Parse
    events: list[LogEvent] = []
    detected: Optional[str] = None

    if format == "auto":
        # Auto-detect format from file extension or content
        if paths:
            # Detect from the first file; applies to all files in this run
            from loglens.reader import _sample_lines, detect_format
            sample = _sample_lines(paths[0])
            detected = detect_format(paths[0], lines=sample)
        elif stdin:
            from loglens.reader import detect_format_stdin
            sample_buf = [
                line for _, line in zip(range(10), reader.read_lines())
                if not line.strip().startswith("#")
            ]
            detected = detect_format_stdin(sample_buf)
            remaining = list(reader.read_lines())
            from loglens.parser import get_parser
            parser = get_parser(detected)
            events = list(parser(iter(sample_buf + remaining)))
        else:
            detected = "plain"

        if not events and detected:
            from loglens.parser import get_parser
            parser = get_parser(detected)
            events = list(parser(reader.read_lines()))
    else:
        # Explicit format
        from loglens.parser import get_parser, parse_json, parse_plain
        if format == "json":
            events = list(parse_json(reader.read_lines()))
        elif format == "plain":
            events = list(parse_plain(reader.read_lines(), multiline=True))
        else:
            parser = get_parser(format)
            events = list(parser(reader.read_lines()))

    if not events:
        return AnalysisResult(
            sources=[str(p) for p in paths] if paths else ["stdin"],
        )

    # 3. Cluster
    groups = cluster_events(events, aggressive=aggressive)

    # 4. Tag
    groups = tag_groups(groups)

    # 5. Rank
    groups = rank_groups(groups)

    error_events = sum(
        1 for e in events if e.severity in ("ERROR", "FATAL", "PANIC", "CRITICAL")
    )

    return AnalysisResult(
        sources=[str(p) for p in paths] if paths else ["stdin"],
        total_events=len(events),
        error_events=error_events,
        groups=groups,
    )