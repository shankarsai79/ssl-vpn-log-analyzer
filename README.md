# SSL-VPN Log Analyzer and Threat Detector

A Python-based command-line project that analyzes SSL-VPN style access logs and detects suspicious authentication, session, and network activity. This project is designed for backend/network security profiles and demonstrates Python automation, log parsing, threat detection, security monitoring, and root-cause-analysis style reporting.

## Why this project?

Enterprise VPN products generate high-volume authentication and session logs. Security and support engineers often need to quickly detect suspicious patterns such as repeated login failures, brute-force attempts, impossible travel, unauthorized access, abnormal session duration, and blocked access events.

This project simulates that workflow using sample SSL-VPN logs and a rule-based detection engine.

## Key Features

- Parses SSL-VPN style authentication and session logs
- Detects brute-force login attempts from the same source IP
- Detects repeated login failures for the same user
- Detects suspicious access from blocked countries or unusual locations
- Detects long-running VPN sessions
- Detects multiple users from the same source IP
- Generates a structured security report in JSON format
- Provides a readable terminal summary
- Includes unit tests and sample logs

## Tech Stack

- Python 3
- Regular Expressions
- JSON
- CLI automation
- Rule-based threat detection
- Pytest

## Project Structure

```text
ssl-vpn-log-analyzer/
├── README.md
├── requirements.txt
├── .gitignore
├── LICENSE
├── sample_logs/
│   └── ssl_vpn_access.log
├── src/
│   ├── analyzer.py
│   ├── cli.py
│   ├── log_parser.py
│   ├── models.py
│   ├── report_writer.py
│   └── rules.py
└── tests/
    └── test_rules.py
```

## Sample Log Format

```text
2026-06-01T10:01:12Z AUTH_FAILURE user=admin ip=203.0.113.10 country=RU reason=invalid_password
2026-06-01T10:02:33Z AUTH_SUCCESS user=shankar ip=10.10.1.25 country=IN session=sess-1001
2026-06-01T13:40:00Z SESSION_END user=shankar ip=10.10.1.25 country=IN session=sess-1001 duration=218
```

## How to Run

### 1. Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the analyzer

```bash
python -m src.cli --input sample_logs/ssl_vpn_access.log --output report.json
```

### 4. View report

```bash
cat report.json
```

## Run Tests

```bash
pytest -q
```

## Example Output

```text
SSL-VPN Log Analyzer Report
Total events processed: 24
Total alerts generated: 8
High severity alerts: 3
Medium severity alerts: 4
Low severity alerts: 1
Report written to: report.json
```

## Detection Rules

| Rule | Description | Severity |
|---|---|---|
| Brute Force Source IP | 5 or more auth failures from same IP | High |
| Repeated User Failures | 4 or more failures for same user | Medium |
| Blocked Country Access | Access attempt from blocked country | High |
| Long VPN Session | Session duration above threshold | Medium |
| Shared Source IP | Multiple users from same source IP | Low/Medium |

## Resume Project Description

Built a Python-based SSL-VPN log analyzer and threat detection tool to parse authentication and session logs, detect brute-force attempts, blocked-country access, abnormal VPN sessions, and repeated login failures. Generated structured JSON security reports and implemented unit tests for rule validation.

## Disclaimer

This is a public educational project created with synthetic sample logs. It does not contain proprietary, confidential, or company-specific code.
