from dataclasses import dataclass
from datetime import datetime
import re

SYSLOG_PREFIX = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.+)$"
)
FAILED_RE = re.compile(
    r"^Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    host: str
    ip: str
    username: str
    success: bool
    invalid_user: bool = False
    port: int | None = None


def parse_ssh_line(line: str, year: int = 2026) -> AuthEvent | None:
    prefix = SYSLOG_PREFIX.match(line.strip())
    if not prefix:
        return None

    ts = datetime.strptime(
        f"{year} {prefix.group('mon')} {prefix.group('day')} {prefix.group('time')}",
        "%Y %b %d %H:%M:%S",
    )
    host = prefix.group("host")
    msg = prefix.group("msg")

    if m := FAILED_RE.match(msg):
        return AuthEvent(
            timestamp=ts,
            host=host,
            ip=m.group("ip"),
            username=m.group("user"),
            success=False,
            invalid_user=bool(m.group("invalid")),
            port=int(m.group("port")),
        )

    if m := ACCEPTED_RE.match(msg):
        return AuthEvent(
            timestamp=ts,
            host=host,
            ip=m.group("ip"),
            username=m.group("user"),
            success=True,
            invalid_user=False,
            port=int(m.group("port")),
        )

    return None
