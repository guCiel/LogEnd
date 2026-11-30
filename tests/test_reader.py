"""Tests for format auto-detection."""

from pathlib import Path

from loglens.reader import detect_format, detect_format_stdin


class TestDetectFormat:
    def test_json_by_extension(self):
        assert detect_format(Path("test.json")) == "json"
        assert detect_format(Path("test.jsonl")) == "json"
        assert detect_format(Path("test.ndjson")) == "json"

    def test_apache_by_content(self):
        path = Path("/tmp/test_apache.log")
        lines = [
            '192.0.2.1 - frank [10/Jul/2026:10:00:01 +0800] "GET /api HTTP/1.1" 200 1234',
        ]
        assert detect_format(path, lines=lines) == "apache"

    def test_glog_by_content(self):
        path = Path("/tmp/test_glog.log")
        lines = [
            'I0709 10:00:01.123456   12345 server.go:100] Health check passed',
        ]
        assert detect_format(path, lines=lines) == "glog"

    def test_logfmt_by_content(self):
        path = Path("/tmp/test_logfmt.log")
        lines = [
            'level=error msg="timeout" user_id=123',
        ]
        assert detect_format(path, lines=lines) == "logfmt"

    def test_syslog_by_content(self):
        path = Path("/tmp/test_syslog.log")
        lines = [
            '<134>Jul  9 10:00:01 myhost myapp[123]: error: connection refused',
        ]
        assert detect_format(path, lines=lines) == "syslog"

    def test_plain_fallback(self):
        path = Path("/tmp/test_plain.log")
        lines = ["just a regular log line"]
        assert detect_format(path, lines=lines) == "plain"

    def test_empty_file(self):
        path = Path("/tmp/test_empty.log")
        assert detect_format(path, lines=[]) == "plain"

    def test_plain_with_py_extension(self):
        path = Path("/tmp/test.py")
        assert detect_format(path, lines=["print('hello')"]) == "plain"


class TestDetectFormatStdin:
    def test_apache(self):
        assert detect_format_stdin([
            '192.0.2.1 - - [10/Jul/2026:10:00:01 +0800] "GET / HTTP/1.1" 200 123',
        ]) == "apache"

    def test_glog(self):
        assert detect_format_stdin([
            'I0709 10:00:01.123456   12345 server.go:100] ok',
        ]) == "glog"

    def test_logfmt(self):
        assert detect_format_stdin([
            'level=error msg="timeout"',
        ]) == "logfmt"

    def test_json(self):
        assert detect_format_stdin([
            '{"level":"error","msg":"timeout"}',
        ]) == "json"

    def test_plain(self):
        assert detect_format_stdin(["hello world"]) == "plain"

    def test_empty(self):
        assert detect_format_stdin([]) == "plain"