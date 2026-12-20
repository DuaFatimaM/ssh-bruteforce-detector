# SSH Brute-Force Log Analyzer

A lightweight Python CLI tool that parses Linux `auth.log` files, detects potential SSH brute-force attempts, escalates severity when a flagged IP subsequently authenticates successfully, and outputs structured JSON alerts mapped to MITRE ATT&CK (`T1110`).

## Problem
Manual review of authentication logs does not scale, and simple failed-login counts often miss the highest-risk signal: **an attacker who fails repeatedly and then logs in**. This script automates triage and emits SIEM-ready JSON alerts with zero external dependencies.

## How to Run
Requires Python 3.8+ (standard library only).

```bash
python3 analyzer.py sample_auth.log --threshold 5
```

Save alerts to a file:
```bash
python3 analyzer.py sample_auth.log --threshold 5 --out alerts.json
```

## Sample Output
```json
{
  "log_file": "sample_auth.log",
  "threshold": 5,
  "total_alerts": 1,
  "alerts": [
    {
      "alert_type": "SSH_BRUTE_FORCE",
      "severity": "CRITICAL",
      "source_ip": "198.51.100.42",
      "failed_attempts": 5,
      "targeted_users": [
        "admin",
        "root"
      ],
      "first_seen": "Dec 20 10:01:12",
      "last_seen": "Dec 20 10:01:25",
      "subsequent_successful_login": true,
      "mitre_attack": "T1110 - Brute Force"
    }
  ]
}
```

## Zero Trust & Security Relevance
Under a **Zero Trust** model ("never trust, always verify"), authentication telemetry is a primary signal for continuous verification and assume-breach detection. Flagging brute-force activity and correlating it with subsequent logins supports rapid containment, while enforcing **least privilege** (disabling root SSH login, requiring key-based/MFA auth) reduces the blast radius if credentials are guessed.

## Next Improvements
- Add sliding time-window filtering (e.g., 5 failures within 60 seconds) to reduce false positives.
- Support IPv6 addresses and rotated `.gz` logs.
- Push alerts to a webhook (Slack/Discord) or ingest into OpenSearch/Splunk.
