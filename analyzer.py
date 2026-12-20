import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

FAILED_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def analyze_log(log_path: Path, threshold: int) -> dict:
    failures = defaultdict(list)
    successes = defaultdict(list)

    with log_path.open("r", encoding="utf-8") as f:
        for line in f:
            if m := FAILED_RE.search(line):
                failures[m.group("ip")].append(
                    {"timestamp": m.group("ts"), "user": m.group("user")}
                )
            elif m := ACCEPTED_RE.search(line):
                successes[m.group("ip")].append(
                    {"timestamp": m.group("ts"), "user": m.group("user")}
                )

    alerts = []
    for ip, events in failures.items():
        if len(events) >= threshold:
            subsequent_login = ip in successes
            alerts.append(
                {
                    "alert_type": "SSH_BRUTE_FORCE",
                    "severity": "CRITICAL" if subsequent_login else "HIGH",
                    "source_ip": ip,
                    "failed_attempts": len(events),
                    "targeted_users": sorted({e["user"] for e in events}),
                    "first_seen": events[0]["timestamp"],
                    "last_seen": events[-1]["timestamp"],
                    "subsequent_successful_login": subsequent_login,
                    "mitre_attack": "T1110 - Brute Force",
                }
            )

    return {
        "log_file": str(log_path),
        "threshold": threshold,
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


def main():
    parser = argparse.ArgumentParser(description="Detect SSH brute-force patterns in auth.log")
    parser.add_argument("log_file", type=Path, help="Path to auth.log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts to trigger alert")
    parser.add_argument("--out", type=Path, help="Optional path to save JSON report")
    args = parser.parse_args()

    report = analyze_log(args.log_file, args.threshold)
    output = json.dumps(report, indent=2)
    print(output)

    if args.out:
        args.out.write_text(output + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
