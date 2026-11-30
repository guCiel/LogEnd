"""Tests for mainstream log format parsers: logfmt, apache, syslog, glog."""

import pytest
from loglens.parser import (
    parse_logfmt,
    parse_apache,
    parse_syslog,
    parse_glog,
)
from loglens.parser import get_parser


class TestLogfmtParser:
    def test_basic_logfmt(self):
        lines = ['level=error msg="payment timeout" user_id=123\n']
        events = list(parse_logfmt(iter(lines)))
        assert len(events) == 1
        assert events[0].severity == "ERROR"
        assert "payment timeout" in events[0].text
    def test_logfmt_with_timestamp(self):
        lines = ['ts=2026-07-09T10:00:01Z level=info msg="health check passed"\n']
        events = list(parse_logfmt(iter(lines)))
        assert len(events) == 1
        assert events[0].severity == "INFO"
        assert events[0].timestamp is not None
    def test_logfmt_multiple_lines(self):
        lines = [
            'level=error msg="timeout" user=123\n',
            'level=error msg="timeout" user=456\n',
            'level=info msg="heartbeat"\n',
        ]
        events = list(parse_logfmt(iter(lines)))
        assert len(events) == 3
        assert sum(1 for e in events if e.severity == "ERROR") == 2
    def test_logfmt_unquoted_values(self):
        lines = ['level=warn msg=slow_query duration=5000ms\n']
        events = list(parse_logfmt(iter(lines)))
        assert len(events) == 1
        assert events[0].severity == "WARN"
    def test_logfmt_with_logger(self):
        lines = ['level=error logger=myapp.handler msg="something broke"\n']
        events = list(parse_logfmt(iter(lines)))
        assert events[0].logger == "myapp.handler"
    def test_empty_line(self):
        events = list(parse_logfmt(iter(["\n"])))
        assert len(events) == 0


class TestApacheParser:
    def test_combined_log_format(self):
        line = '192.0.2.1 - frank [10/Jul/2026:10:00:01 +0800] "GET /api/users HTTP/1.1" 200 1234\n'
        events = list(parse_apache(iter([line])))
        assert len(events) == 1
        assert events[0].severity == "INFO"
        assert '"GET /api/users HTTP/1.1" 200' in events[0].text
    def test_500_error(self):
        line = '192.0.2.1 - - [10/Jul/2026:10:00:02 +0800] "POST /api/payment HTTP/1.1" 500 89\n'
        events = list(parse_apache(iter([line])))
        assert len(events) == 1
        assert events[0].severity == "ERROR"
    def test_404_warning(self):
        line = '192.0.2.1 - - [10/Jul/2026:10:00:03 +0800] "GET /not-found HTTP/1.1" 404 23\n'
        events = list(parse_apache(iter([line])))
        assert len(events) == 1
        assert events[0].severity == "WARN"
    def test_with_referer_and_ua(self):
        line = '192.0.2.1 - - [10/Jul/2026:10:00:04 +0800] "GET / HTTP/1.1" 200 1234 "https://example.com" "Mozilla/5.0"\n'
        events = list(parse_apache(iter([line])))
        assert len(events) == 1
    def test_with_timestamp(self):
        line = '1.2.3.4 - - [10/Jul/2026:10:00:05 +0800] "GET /api HTTP/1.1" 200 50\n'
        events = list(parse_apache(iter([line])))
        assert events[0].timestamp is not None
    def test_multiple_apache_lines(self):
        lines = [
            '1.1.1.1 - - [10/Jul/2026:10:00:00 +0800] "GET /api HTTP/1.1" 200 10\n',
            '2.2.2.2 - - [10/Jul/2026:10:00:01 +0800] "POST /api HTTP/1.1" 500 20\n',
            '3.3.3.3 - - [10/Jul/2026:10:00:02 +0800] "GET /old HTTP/1.1" 404 5\n',
        ]
        events = list(parse_apache(iter(lines)))
        assert len(events) == 3


class TestSyslogParser:
    def test_rfc3164_with_pri(self):
        line = '<134>Jul  9 10:00:01 myhost myapp[123]: error: connection refused\n'
        events = list(parse_syslog(iter([line])))
        assert len(events) == 1
    def test_rfc3164_without_pri(self):
        line = 'Jul  9 10:00:01 myhost sshd[456]: Authentication failure for demo-user from 192.0.2.1\n'
        events = list(parse_syslog(iter([line])))
        assert len(events) == 1
    def test_syslog_severity_detection(self):
        line = '<134>Jul  9 10:00:02 myhost kernel: error: disk failure imminent\n'
        events = list(parse_syslog(iter([line])))
        assert events[0].severity == "ERROR"
    def test_syslog_info(self):
        line = '<14>Jul  9 10:00:03 myhost cron[789]: (root) CMD (echo test)\n'
        events = list(parse_syslog(iter([line])))
        assert events[0].severity == "INFO"
    def test_multiple_syslog(self):
        lines = [
            '<134>Jul  9 10:00:01 host1 app1[100]: error msg1\n',
            '<133>Jul  9 10:00:02 host1 app1[100]: warn msg2\n',
        ]
        events = list(parse_syslog(iter(lines)))
        assert len(events) == 2


class TestGlogParser:
    def test_glog_info(self):
        line = 'I0709 10:00:01.123456   12345 server.go:100] Health check passed\n'
        events = list(parse_glog(iter([line])))
        assert len(events) == 1
        assert events[0].severity == "INFO"
        assert "Health check passed" in events[0].text
    def test_glog_error(self):
        line = 'E0709 10:00:02.654321   12345 controller.go:50] Failed to sync resource\n'
        events = list(parse_glog(iter([line])))
        assert len(events) == 1
        assert events[0].severity == "ERROR"
    def test_glog_warning(self):
        line = 'W0709 10:00:03.111111   12345 client.go:200] Rate limit approaching\n'
        events = list(parse_glog(iter([line])))
        assert len(events) == 1
        assert events[0].severity == "WARN"
    def test_glog_fatal(self):
        line = 'F0709 10:00:04.999999   12345 main.go:10] Fatal error: cannot start\n'
        events = list(parse_glog(iter([line])))
        assert len(events) == 1
        assert events[0].severity == "FATAL"
    def test_glog_with_logger(self):
        line = 'I0709 10:00:05.000000   55555 server.go:200] Listening on :8080\n'
        events = list(parse_glog(iter([line])))
        assert events[0].logger is not None
        assert "server.go" in events[0].logger
    def test_multiple_glog(self):
        lines = [
            'I0709 10:00:00.000000   111 main.go:1] started\n',
            'E0709 10:00:01.000000   111 main.go:2] error\n',
            'I0709 10:00:02.000000   111 main.go:3] done\n',
        ]
        events = list(parse_glog(iter(lines)))
        assert len(events) == 3


class TestGetParser:
    def test_get_parser_by_name(self):
        for name in ("plain", "json", "logfmt", "apache", "syslog", "glog"):
            parser = get_parser(name)
            assert parser is not None, f"No parser for {name}"
    def test_get_parser_unknown_falls_to_plain(self):
        parser = get_parser("unknown_format")
        assert parser is not None