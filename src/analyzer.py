from __future__ import annotations

from typing import Dict, Any

from .log_parser import parse_file
from .report_writer import build_report, write_json_report
from .rules import run_all_rules


def analyze_log_file(input_path: str, output_path: str) -> Dict[str, Any]:
    events = parse_file(input_path)
    alerts = run_all_rules(events)
    report = build_report(events, alerts)
    write_json_report(report, output_path)
    return report
