"""Tests for loglens splitter and parser."""

import pytest
from loglens.parser.splitter import (
    split_events_multiline,
    _detect_severity,
    is_stack_trace_line,
    is_stack_trace_start,
)
from loglens.parser.event import LogEvent
from loglens.parser import parse_plain, parse_json


class TestSeverityDetection:
    def test_detect_error(self):
        assert _detect_severity("ERROR something") == "ERROR"
        assert _detect_severity("[ERROR] something") == "ERROR"

    def test_detect_warn(self):
        assert _detect_severity("WARN something") == "WARN"
        assert _detect_severity("WARNING something") == "WARN"

    def test_detect_info(self):
        assert _detect_severity("INFO something") == "INFO"
        assert _detect_severity("nothing here") == "INFO"

    def test_detect_fatal(self):
        assert _detect_severity("FATAL crash") == "FATAL"
        assert _detect_severity("panic: runtime error") == "PANIC"  # detected by keyword match

    def test_detect_debug(self):
        assert _detect_severity("DEBUG detail") == "DEBUG"

    def test_detect_trace(self):
        assert _detect_severity("TRACE something") == "TRACE"


class TestStacktraceDetection:
    def test_traceback_start(self):
        assert is_stack_trace_start("Traceback (most recent call last)")
        assert not is_stack_trace_start("    File \"app.py\", line 10, in <module>")

    def test_panic_start(self):
        assert is_stack_trace_start("panic: runtime error")
        assert not is_stack_trace_start("goroutine 1 [running]:")

    def test_stack_line(self):
        assert is_stack_trace_line('  File "app.py", line 10, in <module>')
        assert is_stack_trace_line("    at org.example.App.main(App.java:15)")
        assert is_stack_trace_line("        /app/main.go:42 +0x123")
        assert not is_stack_trace_line("ERROR something happened")


class TestMultilineSplitter:
    def test_single_line_events(self):
        lines = [
            "2026-07-09 10:00:01 ERROR first error\n",
            "2026-07-09 10:00:02 INFO second line\n",
        ]
        events = list(split_events_multiline(iter(lines)))
        assert len(events) == 2
        assert events[0].severity == "ERROR"
        assert events[1].severity == "INFO"

    def test_multiline_stacktrace_is_single_event(self):
        lines = [
            "2026-07-09 10:00:01 FATAL panic: runtime error\n",
            "goroutine 1 [running]:\n",
            "main.handleRequest(0xc000123456)\n",
            "        /app/main.go:42 +0x123\n",
        ]
        events = list(split_events_multiline(iter(lines)))
        assert len(events) == 1, f"Expected 1 event, got {len(events)}"
        assert len(events[0].raw_lines) == 4
        assert events[0].severity == "FATAL"

    def test_mixed_stacktrace_and_normal_lines(self):
        lines = [
            "2026-07-09 10:00:01 INFO start\n",
            "2026-07-09 10:00:02 ERROR something broke\n",
            "Traceback (most recent call last):\n",
            '  File "app.py", line 10, in <module>\n',
            "    main()\n",
            "ValueError: invalid id\n",
            "2026-07-09 10:00:03 INFO after crash\n",
        ]
        events = list(split_events_multiline(iter(lines)))
        assert len(events) == 4, f"Expected 4 events, got {len(events)}"
        # The stack trace event includes ValueError
        trace_event = events[2]
        assert len(trace_event.raw_lines) >= 4
        assert any("ValueError" in l for l in trace_event.raw_lines)

    def test_blank_lines_between_events_skipped(self):
        lines = [
            "2026-07-09 10:00:01 ERROR first\n",
            "\n",
            "2026-07-09 10:00:02 ERROR second\n",
        ]
        events = list(split_events_multiline(iter(lines)))
        assert len(events) == 2

    def test_event_without_timestamp(self):
        lines = [
            "ERROR something happened to user 123\n",
            "WARN another thing\n",
        ]
        events = list(split_events_multiline(iter(lines)))
        assert len(events) >= 1

    def test_python_traceback(self):
        lines = [
            "Traceback (most recent call last):\n",
            '  File "app.py", line 10, in <module>\n',
            "    main()\n",
            '  File "app.py", line 5, in main\n',
            "    return 1 / 0\n",
            "ZeroDivisionError: division by zero\n",
            "2026-07-09 10:00:01 INFO recovered\n",
        ]
        events = list(split_events_multiline(iter(lines)))
        assert len(events) == 2
        # First event is the traceback
        assert len(events[0].raw_lines) > 1
        assert events[0].severity == "ERROR"


class TestJsonParser:
    def test_simple_json_line(self):
        lines = [
            '{"level":"ERROR","msg":"payment timeout","user_id":123}\n'
        ]
        events = list(parse_json(iter(lines)))
        assert len(events) == 1
        assert events[0].severity == "ERROR"
        assert "payment timeout" in events[0].text

    def test_json_level_variants(self):
        lines = [
            '{"severity":"WARN","message":"slow query","duration":5000}\n'
        ]
        events = list(parse_json(iter(lines)))
        assert len(events) == 1
        assert events[0].severity == "WARN"

    def test_json_timestamp(self):
        lines = [
            '{"level":"INFO","msg":"started","timestamp":"2026-07-09T10:00:00"}\n'
        ]
        events = list(parse_json(iter(lines)))
        assert len(events) == 1
        assert events[0].timestamp is not None


class TestParsePlain:
    def test_simple(self):
        lines = ["ERROR test message\n"]
        events = list(parse_plain(iter(lines)))
        assert len(events) == 1
        assert events[0].severity == "ERROR"

    def test_multiline_enabled(self):
        lines = [
            "ERROR first\n",
            "  continuation\n",
        ]
        events = list(parse_plain(iter(lines), multiline=True))
        assert len(events) == 1
        assert len(events[0].raw_lines) == 2