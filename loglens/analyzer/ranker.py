"""Priority ranking for error groups."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

from loglens.parser.event import TemplateGroup, severity_rank

# Weights for priority scoring
W_COUNT = 0.35       # Frequency
W_SEVERITY = 0.25    # Severity level
W_RECENCY = 0.25     # How recent
W_SPAN = 0.15        # Time span (how long the issue has persisted)


def compute_priority_score(group: TemplateGroup, now: Optional[datetime] = None) -> float:
    """Compute a priority score for a template group.

    Higher score = more urgent to investigate.

    Factors:
    - Frequency: more occurrences = higher score
    - Severity: FATAL/ERROR > WARN > INFO
    - Recency: still happening now > stopped long ago
    - Time span: persistent over long period > brief spike
    """
    if now is None:
        now = datetime.now()

    score = 0.0

    # --- Frequency (log-scaled) ---
    count = group.count
    freq_score = min(count / 1000, 1.0) * 0.7 + min(count / 100, 1.0) * 0.3
    score += freq_score * W_COUNT

    # --- Severity ---
    sev = severity_rank(group.severity)
    sev_score = sev / 5.0  # Normalize to 0-1
    score += sev_score * W_SEVERITY

    # --- Recency ---
    if group.last_seen:
        hours_ago = (now - group.last_seen).total_seconds() / 3600
        recency_score = max(0, 1 - hours_ago / 24)  # Decay over 24 hours
        score += recency_score * W_RECENCY
    else:
        score += 0.5 * W_RECENCY  # No timestamp: middle ground

    # --- Time span ---
    if group.first_seen and group.last_seen:
        span_hours = (group.last_seen - group.first_seen).total_seconds() / 3600
        span_score = min(span_hours / 24, 1.0)  # Saturate at 24h
        score += span_score * W_SPAN
    elif group.last_seen:
        # Only has last seen: moderate span
        score += 0.3 * W_SPAN

    return round(score, 4)


def rank_groups(groups: list[TemplateGroup]) -> list[TemplateGroup]:
    """Sort groups by priority score (descending) and assign scores."""
    now = datetime.now()
    for group in groups:
        group.priority_score = compute_priority_score(group, now=now)

    groups.sort(key=lambda g: (-g.priority_score, -g.count))
    return groups


def tag_groups(groups: list[TemplateGroup]) -> list[TemplateGroup]:
    """Apply heuristic tags to groups based on template content."""
    tag_map = [
        ("db", ["database", "redis", "mysql", "postgres", "mongo", "sql ", "connection refused", "timeout", "query"]),
        ("network", ["network", "connection", "timeout", "refused", "unreachable", "dns"]),
        ("auth", ["auth", "login", "token", "permission", "forbidden", "unauthorized", "denied"]),
        ("disk", ["disk", "storage", "space", "i/o", "io error"]),
        ("memory", ["memory", "oom", "out of memory", "heap"]),
        ("api", ["api", "endpoint", "route", "http", "rest"]),
        ("config", ["config", "configuration", "setting", "env"]),
        ("panic", ["panic", "nil pointer", "runtime error"]),
        ("validation", ["validation", "invalid", "malformed", "bad request"]),
    ]

    for group in groups:
        template_lower = group.template.lower()
        for tag, keywords in tag_map:
            for kw in keywords:
                if kw in template_lower:
                    group.tags.append(tag)
                    break
        group.tags = list(set(group.tags))  # Deduplicate

    return groups