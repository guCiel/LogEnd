"""Tests for loglens clusterer and ranker."""

import pytest
from loglens.analyzer.cluster import cluster_events
from loglens.analyzer.ranker import rank_groups, tag_groups, compute_priority_score
from loglens.parser.event import LogEvent, TemplateGroup


class TestClusterer:
    def test_empty_events(self):
        groups = cluster_events([])
        assert groups == []

    def test_single_event(self):
        events = [LogEvent(raw_lines=["ERROR test"])]
        groups = cluster_events(events)
        assert len(groups) == 1
        assert groups[0].count == 1

    def test_similar_events_cluster(self):
        events = [
            LogEvent(raw_lines=["ERROR payment timeout for user 123"]),
            LogEvent(raw_lines=["ERROR payment timeout for user 456"]),
            LogEvent(raw_lines=["ERROR payment timeout for user 789"]),
        ]
        groups = cluster_events(events)
        assert len(groups) == 1, f"Expected 1 group, got {len(groups)}"
        assert groups[0].count == 3

    def test_different_events_separate(self):
        events = [
            LogEvent(raw_lines=["ERROR payment timeout"]),
            LogEvent(raw_lines=["ERROR redis connection refused"]),
            LogEvent(raw_lines=["WARN slow query detected"]),
        ]
        groups = cluster_events(events)
        assert len(groups) == 3

    def test_mixed_similar_and_different(self):
        events = [
            LogEvent(raw_lines=["ERROR payment timeout for user 123"]),
            LogEvent(raw_lines=["ERROR payment timeout for user 456"]),
            LogEvent(raw_lines=["ERROR redis connection refused at 198.51.100.2:6379"]),
            LogEvent(raw_lines=["ERROR redis connection refused at 198.51.100.3:6379"]),
        ]
        groups = cluster_events(events)
        assert len(groups) == 2
        # First group (most frequent) should have 2 events
        counts = sorted([g.count for g in groups])
        assert counts == [2, 2]

    def test_template_extraction(self):
        events = [
            LogEvent(raw_lines=["ERROR user 123 login failed"]),
            LogEvent(raw_lines=["ERROR user 456 login failed"]),
        ]
        groups = cluster_events(events)
        assert "<NUM>" in groups[0].template


class TestRanker:
    def test_rank_by_frequency(self):
        g1 = TemplateGroup(template="common", events=[LogEvent(raw_lines=["a"])] * 10)
        g2 = TemplateGroup(template="rare", events=[LogEvent(raw_lines=["b"])] * 1)
        groups = rank_groups([g2, g1])
        assert groups[0].template == "common"
        assert groups[0].count == 10

    def test_severity_boost(self):
        g_error = TemplateGroup(
            template="error", severity="ERROR",
            events=[LogEvent(raw_lines=["a"], severity="ERROR")],
        )
        g_info = TemplateGroup(
            template="info", severity="INFO",
            events=[LogEvent(raw_lines=["b"], severity="INFO")],
        )
        # Both have count 1, but error should rank higher
        groups = rank_groups([g_info, g_error])
        assert groups[0].template == "error"

    def test_tagging(self):
        group = TemplateGroup(
            template="redis connection refused at <IP>:<NUM>",
            events=[LogEvent(raw_lines=["test"])],
        )
        groups = tag_groups([group])
        assert "db" in groups[0].tags
        assert "network" in groups[0].tags

    def test_priority_score_in_range(self):
        group = TemplateGroup(
            template="test", severity="ERROR",
            events=[LogEvent(raw_lines=["test"], severity="ERROR")] * 10,
        )
        score = compute_priority_score(group)
        assert 0 <= score <= 1.0, f"Expected score in [0,1], got {score}"

    def test_score_zero_for_empty(self):
        group = TemplateGroup(
            template="empty", severity="INFO",
            events=[],
        )
        score = compute_priority_score(group)
        assert score >= 0