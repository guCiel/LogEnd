"""CLI entry point for loglens."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from loglens import __version__
from loglens.analyzer import analyze
from loglens.reporter import generate_html, generate_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loglens",
        description="Turn noisy logs into actionable error clusters.",
        epilog="Example: loglens analyze app.log -o report.html",
    )
    parser.add_argument(
        "--version", action="version", version=f"loglens {__version__}"
    )

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # --- analyze ---
    analyze_p = sub.add_parser("analyze", help="Analyze log files and generate a report")
    analyze_p.add_argument(
        "files",
        nargs="*",
        type=Path,
        help="Log files to analyze (use - for stdin)",
    )
    analyze_p.add_argument(
        "-f", "--format",
        choices=["auto", "plain", "json", "logfmt", "apache", "syslog", "glog"],
        default="auto",
        help="Log format: auto, plain, json, logfmt, apache, syslog, glog (default: auto-detect)",
    )
    analyze_p.add_argument(
        "-o", "--output",
        type=str,
        default="",
        help="Output file path (default: stdout)",
    )
    analyze_p.add_argument(
        "--format-output",
        choices=["markdown", "html", "text"],
        default="markdown",
        help="Report format (default: markdown)",
    )
    analyze_p.add_argument(
        "--stdin",
        action="store_true",
        help="Read from stdin",
    )
    analyze_p.add_argument(
        "--aggressive",
        action="store_true",
        help="Use aggressive normalization (slower but may merge more)",
    )
    analyze_p.add_argument(
        "-n", "--top",
        type=int,
        default=0,
        help="Show top N error groups in console summary (default: all)",
    )

    # --- serve ---
    serve_p = sub.add_parser("serve", help="Start local web viewer for a report")
    serve_p.add_argument(
        "file",
        type=str,
        help="Analysis result JSON file (future)",
    )
    serve_p.add_argument(
        "--port", type=int, default=8080, help="Port to serve on"
    )

    return parser


def cmd_analyze(args: argparse.Namespace) -> int:
    """Run the analyze command."""
    paths = args.files
    use_stdin = args.stdin

    if not paths and not use_stdin:
        # Check if data is piped in
        if not sys.stdin.isatty():
            use_stdin = True
        else:
            print("Error: specify log file(s) or use --stdin", file=sys.stderr)
            return 1

    try:
        result = analyze(
            paths=paths if paths else None,
            format=args.format,
            stdin=use_stdin,
            aggressive=args.aggressive,
        )
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    if not result.groups:
        print("No log events found or no issues detected.")
        return 0

    # Generate report
    if args.format_output == "html":
        report = generate_html(result)
    elif args.format_output == "markdown":
        report = generate_markdown(result)
    else:
        report = _generate_text_summary(result, top_n=args.top)

    # Output
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"Report written to {args.output}")
        print(f"  Total events: {result.total_events}")
        print(f"  Error events: {result.error_events}")
        print(f"  Error groups: {result.group_count}")
        print(f"  Top issue: {result.groups[0].template[:60]} ({result.groups[0].count}x)")
    else:
        print(report)

    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    """Run the serve command."""
    print(f"Serve command coming soon! (would serve {args.file})")
    print("For now, use 'loglens analyze -o report.html' and open the file in a browser.")
    return 0


def _generate_text_summary(result, top_n: int = 10) -> str:
    """Generate a simple text summary for terminal output."""
    lines = [
        "=" * 60,
        "  LogLens Analysis",
        "=" * 60,
        f"  Sources:      {', '.join(result.sources)}",
        f"  Total events: {result.total_events}",
        f"  Error events: {result.error_events}",
        f"  Error groups: {result.group_count}",
        f"  Noise conc.:  Top 3 groups = {result.noise_ratio * 100:.1f}%",
        "",
        "  Top Issues:",
    ]
    display_groups = result.groups[:top_n] if top_n > 0 else result.groups
    for i, group in enumerate(display_groups, 1):
        tags_str = f" [{','.join(group.tags)}]" if group.tags else ""
        lines.append(f"  {i:2d}. [{group.severity:5s}] {group.template[:80]}{tags_str}")
        lines.append(f"      {group.count:5d}x  (score: {group.priority_score:.2f})")
    lines.append("=" * 60)
    return "\n".join(lines)


def main() -> None:
    """Main entry point."""
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "analyze":
        sys.exit(cmd_analyze(args))
    elif args.command == "serve":
        sys.exit(cmd_serve(args))
    else:
        parser.print_help()
        sys.exit(0 if args.command is None else 1)


if __name__ == "__main__":
    main()