from __future__ import annotations

import argparse

from .analyzer import analyze_log_file


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze SSL-VPN access logs and generate threat report.")
    parser.add_argument("--input", required=True, help="Path to SSL-VPN access log file")
    parser.add_argument("--output", default="report.json", help="Path to output JSON report")
    args = parser.parse_args()

    report = analyze_log_file(args.input, args.output)
    summary = report["summary"]
    severity_counts = summary.get("severity_counts", {})

    print("SSL-VPN Log Analyzer Report")
    print(f"Total events processed: {summary['total_events']}")
    print(f"Total alerts generated: {summary['total_alerts']}")
    print(f"High severity alerts: {severity_counts.get('HIGH', 0)}")
    print(f"Medium severity alerts: {severity_counts.get('MEDIUM', 0)}")
    print(f"Low severity alerts: {severity_counts.get('LOW', 0)}")
    print(f"Report written to: {args.output}")


if __name__ == "__main__":
    main()
