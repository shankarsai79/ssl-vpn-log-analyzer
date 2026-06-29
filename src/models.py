from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Optional, Dict, Any


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime
    event_type: str
    user: str
    ip: str
    country: str
    reason: Optional[str] = None
    session: Optional[str] = None
    duration_minutes: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["timestamp"] = self.timestamp.isoformat()
        return payload


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    severity: str
    description: str
    evidence: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
