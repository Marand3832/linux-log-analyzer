from dataclasses import asdict
import json
from pathlib import Path

from analyzer.detectors.brute_force import Finding


def render_text(
    log_path: Path,
    total_events: int,
    skipped_lines: int,
    allowlisted_events: int,
    findings: list[Finding],
) -> str:
    lines = [
        "=== SSH Log Analysis Report (v2) ===",
        f"File scanned: {log_path}",
        f"Parsed events: {total_events} | Skipped lines: {skipped_lines} | Allowlisted events: {allowlisted_events}",
        "",
    ]
    if not findings:
        lines.append("No suspicious SSH activity detected.")
        return "\n".join(lines)

    for f in findings:
        users = ", ".join(f.usernames)
        sigs = ", ".join(f.signals)
        lines.append(
            f"- {f.ip}: {f.failed_attempts} failed (peak {f.max_window_failures} in window) "
            f"| users: [{users}] | signals: [{sigs}]"
        )
    return "\n".join(lines)


def render_json(
    log_path: Path,
    total_events: int,
    skipped_lines: int,
    allowlisted_events: int,
    findings: list[Finding],
) -> str:
    payload = {
        "file_scanned": str(log_path),
        "parsed_events": total_events,
        "skipped_lines": skipped_lines,
        "allowlisted_events": allowlisted_events,
        "findings": [
            {
                **asdict(f),
                "first_seen": f.first_seen.isoformat(),
                "last_seen": f.last_seen.isoformat(),
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2)
