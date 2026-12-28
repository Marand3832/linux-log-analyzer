# Linux Log Analyzer (`v2.0.0`)

A modular Python CLI tool that parses Linux SSH authentication logs (`auth.log`), detects brute-force bursts, user enumeration, and post-failure logins, and outputs human-readable or structured JSON reports.

## What's New: `v1.0` vs. `v2.0.0`

| Feature | `v1.0` / `v1.0.0` | `v2.0.0` |
| --- | --- | --- |
| Architecture | Single-file script (`analyzer.py`) | Modular package (`analyzer/parsers`, `detectors`, `reporters`, `cli.py`) |
| Detection | Basic failed-login count per IP | Sliding-window burst, user enumeration, and success-after-failures |
| Noise Filtering | None | IP & CIDR allowlisting (`--allowlist`, `--allowlist-file`) |
| Output Formats | Plain text only | Plain text and structured JSON (`--format json`) |
| CLI | Hardcoded / basic path | Full `argparse` interface with configurable thresholds and window |

## Project Structure

```text
linux-log-analyzer/
├── analyzer/
│   ├── cli.py
│   ├── parsers/ssh_auth.py
│   ├── detectors/brute_force.py
│   └── reporters/formats.py
├── samples/sample_auth.log
└── analyzer.pycat <<'EOF' > README.md
# Linux Log Analyzer (`v2.0.0`)

A modular Python CLI tool that parses Linux SSH authentication logs (`auth.log`), detects brute-force bursts, user enumeration, and post-failure logins, and outputs human-readable or structured JSON reports.

## What's New: `v1.0` vs. `v2.0.0`

| Feature | `v1.0` / `v1.0.0` | `v2.0.0` |
| --- | --- | --- |
| Architecture | Single-file script (`analyzer.py`) | Modular package (`analyzer/parsers`, `detectors`, `reporters`, `cli.py`) |
| Detection | Basic failed-login count per IP | Sliding-window burst, user enumeration, and success-after-failures |
| Noise Filtering | None | IP & CIDR allowlisting (`--allowlist`, `--allowlist-file`) |
| Output Formats | Plain text only | Plain text and structured JSON (`--format json`) |
| CLI | Hardcoded / basic path | Full `argparse` interface with configurable thresholds and window |

## Project Structure

```text
linux-log-analyzer/
├── analyzer/
│   ├── cli.py
│   ├── parsers/ssh_auth.py
│   ├── detectors/brute_force.py
│   └── reporters/formats.py
├── samples/sample_auth.log
└── analyzer.py
cat <<'EOF' >> README.md

## Usage

```bash
python3 -m analyzer.cli samples/sample_auth.log
python3 -m analyzer.cli samples/sample_auth.log --allowlist 198.51.100.0/24 --format json
python3 -m analyzer.cli samples/sample_auth.log --threshold 5 --window-seconds 60
python3 -m analyzer.cli samples/sample_auth.log --allowlist-file trusted_ips.txt
CLI Options

## Benchmark

> Tested locally on a synthetic 100,000-line `auth.log` (250 unique RFC 5737 IPs) with `--format json` output: **2.55 s** wall-clock time (`~39,000 lines/sec`).
