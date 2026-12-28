import argparse
from datetime import timedelta
from pathlib import Path

from analyzer.detectors.brute_force import detect_threats, is_allowlisted, parse_allowlist
from analyzer.parsers.ssh_auth import AuthEvent, parse_ssh_line
from analyzer.reporters.formats import render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze SSH auth logs (v2).")
    parser.add_argument(
        "logfile",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "samples" / "sample_auth.log",
        help="Path to auth log file",
    )
    parser.add_argument("--threshold", type=int, default=3, help="Failures in window to alert")
    parser.add_argument("--window-seconds", type=int, default=120, help="Sliding window in seconds")
    parser.add_argument("--year", type=int, default=2026, help="Year for syslog timestamps")
    parser.add_argument(
        "--allowlist",
        nargs="*",
        default=[],
        help="Trusted IPs or CIDRs to ignore (e.g. 192.168.1.50 10.0.0.0/8)",
    )
    parser.add_argument(
        "--allowlist-file",
        type=Path,
        help="Optional file with one trusted IP or CIDR per line",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format",
    )
    return parser


def load_allowlist_entries(args: argparse.Namespace) -> list[str]:
    entries = list(args.allowlist or [])
    if args.allowlist_file and args.allowlist_file.exists():
        for line in args.allowlist_file.read_text(encoding="utf-8").splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean:
                entries.append(clean)
    return entries


def main() -> int:
    args = build_parser().parse_args()
    if not args.logfile.exists():
        print(f"Error: Could not find {args.logfile}")
        return 1

    allow_nets = parse_allowlist(load_allowlist_entries(args))
    events: list[AuthEvent] = []
    skipped_lines = 0
    allowlisted_events = 0

    with args.logfile.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            ev = parse_ssh_line(line, year=args.year)
            if ev is None:
                skipped_lines += 1
                continue
            events.append(ev)
            if is_allowlisted(ev.ip, allow_nets):
                allowlisted_events += 1

    findings = detect_threats(
        events,
        threshold=args.threshold,
        window=timedelta(seconds=args.window_seconds),
        allowlist=allow_nets,
    )

    if args.format == "json":
        print(render_json(args.logfile, len(events), skipped_lines, allowlisted_events, findings))
    else:
        print(render_text(args.logfile, len(events), skipped_lines, allowlisted_events, findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
