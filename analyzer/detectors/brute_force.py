from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress

from analyzer.parsers.ssh_auth import AuthEvent


@dataclass
class Finding:
    ip: str
    failed_attempts: int
    max_window_failures: int
    usernames: list[str]
    first_seen: datetime
    last_seen: datetime
    succeeded_after_failures: bool
    signals: list[str]


def parse_allowlist(entries: list[str] | None) -> list[ipaddress._BaseNetwork]:
    if not entries:
        return []
    networks: list[ipaddress._BaseNetwork] = []
    for raw in entries:
        item = raw.strip()
        if not item:
            continue
        networks.append(ipaddress.ip_network(item, strict=False))
    return networks


def is_allowlisted(ip_str: str, allowlist: list[ipaddress._BaseNetwork]) -> bool:
    if not allowlist:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in allowlist)


def detect_threats(
    events: list[AuthEvent],
    threshold: int = 3,
    window: timedelta = timedelta(minutes=2),
    multi_user_threshold: int = 3,
    allowlist: list[ipaddress._BaseNetwork] | None = None,
) -> list[Finding]:
    active_allowlist = allowlist or []
    failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    earliest_success_by_ip: dict[str, datetime] = {}

    for ev in events:
        if is_allowlisted(ev.ip, active_allowlist):
            continue
        if ev.success:
            prev = earliest_success_by_ip.get(ev.ip)
            if prev is None or ev.timestamp < prev:
                earliest_success_by_ip[ev.ip] = ev.timestamp
        else:
            failures_by_ip[ev.ip].append(ev)

    findings: list[Finding] = []
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda e: e.timestamp)
        active: deque[AuthEvent] = deque()
        peak = 0

        for ev in failures:
            active.append(ev)
            cutoff = ev.timestamp - window
            while active and active[0].timestamp < cutoff:
                active.popleft()
            peak = max(peak, len(active))

        usernames = sorted({e.username for e in failures if e.username})
        first_seen = failures[0].timestamp
        last_seen = failures[-1].timestamp
        success_ts = earliest_success_by_ip.get(ip)
        succeeded_after = success_ts is not None and success_ts >= first_seen

        signals: list[str] = []
        if peak >= threshold:
            signals.append("brute_force_burst")
        if len(usernames) >= multi_user_threshold:
            signals.append("user_enumeration")
        if succeeded_after:
            signals.append("success_after_failures")

        if signals:
            findings.append(
                Finding(
                    ip=ip,
                    failed_attempts=len(failures),
                    max_window_failures=peak,
                    usernames=usernames,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    succeeded_after_failures=succeeded_after,
                    signals=signals,
                )
            )

    findings.sort(
        key=lambda f: (
            -int(f.succeeded_after_failures),
            -f.max_window_failures,
            -f.failed_attempts,
            f.ip,
        )
    )
    return findings
