# Linux SSH Log Analyzer

A lightweight Python script that parses Linux authentication logs (`auth.log`) to detect potential SSH brute-force attacks and summarize failed login attempts by IP address.

## What It Detects
* Failed SSH password attempts (including invalid user probes) using regular expressions.
* Groups failed attempts by source IP and lists targeted usernames.
* Flags IPs that reach the brute-force threshold (3+ failed attempts).

## How to Run
python3 analyzer.py

## Sample Output
=== SSH Log Analysis Report ===
File scanned: sample_auth.log
Total failed SSH attempts: 9

Failed Attempts by IP:
  203.0.113.45: 5 failed (users: admin, root, test, ubuntu)  <-- ALERT: Possible brute force
  192.0.2.88: 3 failed (users: root)  <-- ALERT: Possible brute force
  198.51.100.12: 1 failed (users: jdoe)
