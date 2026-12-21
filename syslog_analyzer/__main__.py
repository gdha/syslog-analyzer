"""CLI entry point: python -m syslog_analyzer"""

from __future__ import annotations

import argparse
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

from .analyzer import analyze_paths
from .logs import default_log_paths, resolve_log_paths
from .patterns import DEFAULT_LOG_PATHS
from .report import format_json, format_text


def _parse_since(value: str) -> date:
    lowered = value.lower()
    if lowered == "today":
        return date.today()
    if lowered == "yesterday":
        return date.today() - timedelta(days=1)
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "--since must be 'today', 'yesterday', or in YYYY-MM-DD format"
        ) from exc


def _default_run_log_path() -> Path:
    return Path(f"/var/log/syslog-analyzer-{date.today():%F}")


def _write_run_log(path: Path, body: str) -> Path:
    stamp = datetime.now().isoformat(timespec="seconds")
    for candidate in (path, Path.cwd() / path.name):
        try:
            with candidate.open("a", encoding="utf-8") as fh:
                fh.write(f"\n=== {stamp} ===\n")
                fh.write(body)
                fh.write("\n")
            return candidate
        except OSError:
            continue
    raise OSError(f"Could not write run log to {path} or {Path.cwd() / path.name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan system logs for serious errors and security-related activity.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help=f"Log files to scan (default: {', '.join(DEFAULT_LOG_PATHS)})",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="Write report to FILE instead of stdout",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON instead of human-readable text",
    )
    parser.add_argument(
        "--include-info",
        action="store_true",
        help="Include informational security events (e.g. successful SSH logins)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="low",
        help="Only report events at or above this severity (default: low)",
    )
    parser.add_argument(
        "--max-per-category",
        type=int,
        default=10,
        metavar="N",
        help="Max sample lines shown per category in text output (default: 10)",
    )
    parser.add_argument(
        "--no-rotated",
        action="store_true",
        help="Scan only the active log files, not rotated archives (.1, .2.gz, …)",
    )
    parser.add_argument(
        "--max-rotations",
        type=int,
        default=None,
        metavar="N",
        help="Limit rotated archives per log (e.g. 2 → active + .1 + .2.gz)",
    )
    parser.add_argument(
        "--gap-threshold",
        type=float,
        default=300,
        metavar="SECONDS",
        help=(
            "Report log silences longer than this many seconds as gaps (default: 300). "
            "Set to 0 to disable gap detection."
        ),
    )
    parser.add_argument(
        "--since",
        type=_parse_since,
        metavar="WHEN",
        help="Analyze only entries since: today, yesterday, or YYYY-MM-DD",
    )
    parser.add_argument(
        "--journal",
        "--include-journal",
        dest="include_journal",
        action="store_true",
        help="Include entries from the systemd journal",
    )

    args = parser.parse_args(argv)
    include_rotated = not args.no_rotated

    if args.paths:
        paths = resolve_log_paths(
            args.paths,
            include_rotated=include_rotated,
            max_rotations=args.max_rotations,
        )
        if args.include_journal:
            paths.append("journal")
    else:
        paths = default_log_paths(
            include_rotated=include_rotated,
            max_rotations=args.max_rotations,
        )
        if args.include_journal:
            paths.append("journal")

    report = analyze_paths(
        paths,
        include_info=args.include_info,
        min_severity=args.min_severity,
        gap_threshold=args.gap_threshold,
        since=args.since,
    )

    if args.json:
        body = format_json(report)
    else:
        body = format_text(report, max_per_category=args.max_per_category)

    if args.output:
        Path(args.output).write_text(body + "\n", encoding="utf-8")
    else:
        print(body)

    try:
        written_path = _write_run_log(_default_run_log_path(), body)
        if written_path.parent != Path("/var/log"):
            print(
                f"Warning: /var/log not writable, wrote run log to {written_path}",
                file=sys.stderr,
            )
    except OSError as exc:
        print(f"Warning: could not write run log: {exc}", file=sys.stderr)

    if report.attack_indicators():
        return 2
    if report.highest_serious_severity() in ("critical", "high"):
        return 1
    if report.gaps:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
