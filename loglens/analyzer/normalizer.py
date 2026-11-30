"""Parameter normalizer — replaces dynamic values with placeholders."""

from __future__ import annotations

import re
from typing import Optional

# ---------------------------------------------------------------------------
# Regex constants — order matters: more specific patterns first
# ---------------------------------------------------------------------------

_RE_SHA_HASH = re.compile(r"\b[0-9a-f]{40}\b|\b[0-9a-f]{32}\b")
_RE_UUID = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_RE_IPV4 = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_RE_IPV6 = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
    r"|\b(?:[0-9a-fA-F]{1,4}:){1,7}:"
    r"|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b"
)
_RE_URL = re.compile(
    r"https?://[^\s<>\"']+"
)
_RE_FILEPATH = re.compile(
    r"(?:/[\w\-./]+)+/([\w\-]+\.[a-z]{2,4})"
    r"|(?:[A-Za-z]:\\[^:\s]+)"
)
_RE_NUMBER = re.compile(r"\b\d+(?:\.\d+)?(?:ms|s|h|kb|mb|gb|%|)\b", re.IGNORECASE)
_RE_TIMESTAMP_ISO = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_RE_TIMESTAMP_SYSLOG = re.compile(
    r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)
_RE_HEX_COLOR = re.compile(r"#[0-9a-fA-F]{6}\b")
_RE_HEX_TOKEN = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_RE_BASE64_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")

# Stack trace frame patterns
_RE_TRACEBACK_HEADER = re.compile(r"^Traceback\s+\(most recent call last\)")
_RE_FILE_LINE = re.compile(r'File\s+"([^"]+)"', re.MULTILINE)
_RE_AT_FRAME = re.compile(r"\s+at\s+\S+\.\S+\(.*?\)")
_RE_GOROUTINE = re.compile(r"^goroutine\s+\d+")
_RE_PANIC = re.compile(r"^panic:\s")

# SQL payload
_RE_SQL_IN = re.compile(r"\bIN\s*\([^)]{10,}\)", re.IGNORECASE)
_RE_SQL_VALUES = re.compile(r"\bVALUES?\s*\([^)]{10,}\)", re.IGNORECASE)

# JSON-like payloads
_RE_JSON_PAYLOAD = re.compile(r'\{[^{}]{20,}\}')
_RE_BRACKET_PAYLOAD = re.compile(r'\[[^\[\]]{20,}\]')

# Memory addresses (Go, C, etc.)
_RE_POINTER = re.compile(r"\b0x[0-9a-fA-F]{4,16}\b")


def normalize_line(line: str, aggressive: bool = False) -> str:
    """Normalize a log line by replacing dynamic values with placeholders.

    The goal is to produce a stable "template key" so that lines differing
    only in parameters (IDs, IPs, timestamps, etc.) map to the same group.

    Args:
        line: The raw log line.
        aggressive: If True, also normalize hex tokens, base64, payloads.

    Returns:
        Normalized string with placeholders.
    """
    text = line

    # --- Timestamps (highest priority — they vary most) ---
    text = _RE_TIMESTAMP_ISO.sub("<TIME>", text)
    text = _RE_TIMESTAMP_SYSLOG.sub("<TIME>", text)

    # --- Hashes ---
    text = _RE_SHA_HASH.sub("<HASH>", text)
    text = _RE_UUID.sub("<UUID>", text)

    # --- Network ---
    text = _RE_IPV6.sub("<IP>", text)
    text = _RE_IPV4.sub("<IP>", text)
    text = _RE_URL.sub("<URL>", text)

    # --- File paths ---
    text = _RE_FILEPATH.sub("<PATH>", text)

    # --- Numbers ---
    text = _RE_NUMBER.sub("<NUM>", text)

    # --- Aggressive mode: extra noise removal ---
    if aggressive:
        text = _RE_HEX_COLOR.sub("<HEX>", text)
        text = _RE_HEX_TOKEN.sub("<TOKEN>", text)
        text = _RE_BASE64_TOKEN.sub("<TOKEN>", text)
        text = _RE_POINTER.sub("<PTR>", text)
        text = _RE_SQL_IN.sub("IN (<...>)", text)
        text = _RE_SQL_VALUES.sub("VALUES (<...>)", text)
        text = _RE_JSON_PAYLOAD.sub("{...}", text)
        text = _RE_BRACKET_PAYLOAD.sub("[...]", text)

    # --- Collapse multiple spaces ---
    text = re.sub(r"\s+", " ", text).strip()

    return text


def extract_stacktrace_summary(lines: list[str]) -> Optional[str]:
    """Extract the root cause line from a stack trace (e.g., ValueError: ...).

    For Python tracebacks, the last line(s) contain the actual exception.
    For Go panics, the first line contains the panic message.
    """
    if not lines:
        return None

    text = "\n".join(lines)

    # Python: find the last non-empty, non-indented line
    if _RE_TRACEBACK_HEADER.match(lines[0]) or any("Traceback" in l for l in lines[:3]):
        # Walk backwards to find the exception line
        for line in reversed(lines):
            stripped = line.strip()
            if stripped and not stripped.startswith("File") and not stripped.startswith(
                "Traceback"
            ):
                return stripped

    # Go panic
    if _RE_PANIC.match(lines[0]) or _RE_GOROUTINE.match(lines[0]):
        for line in lines:
            if _RE_PANIC.match(line):
                return line.strip()
            # After goroutine header, there's usually the panic line
            if "(" in line and ")" in line and ":" in line:
                continue

    # Generic: return first non-generic line
    for line in lines:
        stripped = line.strip()
        if "error" in stripped.lower() or "exception" in stripped.lower() or "failed" in stripped.lower():
            return stripped[:200]

    return lines[0][:200]


def derive_template(events: list) -> str:
    """Derive a human-readable template from multiple normalized events.

    The template keeps the placeholder form but is cleaned up for display.
    """
    if not events:
        return ""

    # Use the first event's normalized form as the template
    template = events[0].normalized or ""
    return template


def get_template_key(event) -> str:
    """Get the grouping key for an event."""
    if event.normalized:
        return event.normalized
    return normalize_line(event.first_line)