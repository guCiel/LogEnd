"""Tests for loglens normalizer."""

import pytest
from loglens.analyzer.normalizer import normalize_line, get_template_key
from loglens.parser.event import LogEvent


class TestNormalizer:
    def test_number_replacement(self):
        assert "<NUM>" in normalize_line("error for user 123")
        assert normalize_line("timeout 500ms").count("<NUM>") >= 1

    def test_ip_replacement(self):
        result = normalize_line("connect to 198.51.100.2:6379")
        assert "<IP>" in result

    def test_uuid_replacement(self):
        result = normalize_line("user 550e8400-e29b-41d4-a716-446655440000 logged in")
        assert "<UUID>" in result

    def test_url_replacement(self):
        result = normalize_line("GET https://api.example.com/v1/users/123")
        assert "<URL>" in result

    def test_filepath_replacement(self):
        result = normalize_line("open /data/logs/app.log failed")
        assert "<PATH>" in result

    def test_timestamp_replacement(self):
        result = normalize_line("2026-07-09 10:00:01 ERROR something happened")
        # Timestamp at start - should still be replaced
        assert "<TIME>" in result

    def test_similar_lines_map_to_same_key(self):
        e1 = LogEvent(raw_lines=["ERROR payment timeout for user 123 order 999"])
        e2 = LogEvent(raw_lines=["ERROR payment timeout for user 456 order 1000"])
        k1 = get_template_key(e1)
        k2 = get_template_key(e2)
        assert k1 == k2, f"Expected same key, got '{k1}' vs '{k2}'"

    def test_different_lines_map_to_different_keys(self):
        e1 = LogEvent(raw_lines=["ERROR payment timeout for user 123"])
        e2 = LogEvent(raw_lines=["ERROR redis connection refused at 198.51.100.2:6379"])
        k1 = get_template_key(e1)
        k2 = get_template_key(e2)
        assert k1 != k2

    def test_aggressive_normalization(self):
        line = "token demo-token-value expired"
        result = normalize_line(line, aggressive=True)
        assert "<TOKEN>" in result or "<HASH>" in result

    def test_hex_replacement(self):
        line = "pointer 0xc000123456 invalid"
        result = normalize_line(line, aggressive=True)
        assert "<PTR>" in result

    def test_hash_replacement(self):
        line = "commit a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"
        result = normalize_line(line)
        assert "<HASH>" in result

    def test_line_with_payload(self):
        line = 'request body {"user":"demo-user","password":"<REDACTED_PASSWORD>","email":"user@example.invalid"}'
        result = normalize_line(line, aggressive=True)
        assert "{...}" in result

    def test_mixed_patterns(self):
        """Test that a line with multiple patterns gets all normalized."""
        line = "2026-07-09 10:00:01 ERROR user 123 from 192.0.2.1: timeout for order abc-123"
        result = normalize_line(line, aggressive=True)
        assert "<TIME>" in result
        assert "<NUM>" in result
        assert "<IP>" in result

    def test_empty_line(self):
        assert normalize_line("") == ""

    def test_no_patterns(self):
        result = normalize_line("hello world")
        assert result == "hello world"