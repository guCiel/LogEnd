"""Template clustering — groups similar events by normalized template."""

from __future__ import annotations

from collections import OrderedDict
from typing import Iterator

from loglens.analyzer.normalizer import (
    extract_stacktrace_summary,
    get_template_key,
    normalize_line,
)
from loglens.parser.event import LogEvent, TemplateGroup


class Clusterer:
    """Clusters LogEvents into TemplateGroups by their normalized form."""

    def __init__(self, aggressive: bool = False, min_similar: float = 0.8):
        self.aggressive = aggressive
        self.min_similar = min_similar

    def cluster(self, events: list[LogEvent]) -> list[TemplateGroup]:
        """Group events by their normalized template key."""
        groups: OrderedDict[str, list[LogEvent]] = OrderedDict()

        for event in events:
            # Normalize
            normalized = normalize_line(event.first_line, aggressive=self.aggressive)
            event.normalized = normalized

            # For stack traces, append the summary
            if len(event.raw_lines) > 1:
                summary = extract_stacktrace_summary(event.raw_lines)
                if summary:
                    summary_norm = normalize_line(summary, aggressive=self.aggressive)
                    event.normalized = f"{normalized} | {summary_norm}"

            key = event.normalized
            if key not in groups:
                groups[key] = []
            groups[key].append(event)

        result = []
        for template, evts in groups.items():
            group = TemplateGroup(
                template=template,
                events=evts,
            )
            group.compute_stats()
            result.append(group)

        return result


def cluster_events(events: list[LogEvent], aggressive: bool = False) -> list[TemplateGroup]:
    """Convenience function to cluster events."""
    clusterer = Clusterer(aggressive=aggressive)
    return clusterer.cluster(events)