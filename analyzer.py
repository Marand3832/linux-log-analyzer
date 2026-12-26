import re
from collections import Counter
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent / "sample_auth.log"
BRUTE_FORCE_THRESHOLD = 3
FAILED_SSH_PATTERN = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})")

def analyze_log(log_path: Path, threshold: int = BRUTE_FORCE_THRESHOLD) -> None:
    if not log_path.exists():
        print(f"Error: Could not find {log_path}.")
        return
    failed_by_ip = Counter()
    users_by_ip = {}
    with log_path.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            match = FAILED_SSH_PATTERN.search(line)
            if match:
                ip = match.group("ip")
                user = match.group("user")
                failed_by_ip[ip] += 1
                users_by_ip.setdefault(ip, set()).add(user)
    print("=== SSH Log Analysis Report ===")
    print(f"File scanned: {log_path}")
    print(f"Total failed SSH attempts: {sum(failed_by_ip.values())}\n")
    print("Failed Attempts by IP:")
    for ip, count in failed_by_ip.most_common():
        users = ", ".join(sorted(users_by_ip[ip]))
        flag = "  <-- ALERT: Possible brute force" if count >= threshold else ""
        print(f"  {ip}: {count} failed (users: {users}){flag}")

if __name__ == "__main__":
    analyze_log(LOG_FILE)
