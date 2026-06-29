from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List, Any

from .models import Alert, LogEvent


def build_report(events: List[LogEvent], alerts: List[Alert]) -> Dict[str, Any]:
    severity_counts = Counter(alert.severity for alert in alerts)
    event_counts = Counter(event.event_type for event in events)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_events": len(events),
            "total_alerts": len(alerts),
            "event_counts": dict(event_counts),
            "severity_counts": dict(severity_counts),
        },
        "alerts": [alert.to_dict() for alert in alerts],
    }


def write_json_report(report: Dict[str, Any], output_path: str) -> None:
    with open(output_path, "w", encoding="utf-8") as file_handle:
        json.dump(report, file_handle, indent=2)
