from __future__ import annotations

from collections import Counter, defaultdict
from typing import Iterable, List, Set

from .models import Alert, LogEvent


def detect_brute_force_by_ip(events: Iterable[LogEvent], threshold: int = 5) -> List[Alert]:
    failures = [event for event in events if event.event_type == "AUTH_FAILURE"]
    counts = Counter(event.ip for event in failures)
    alerts: List[Alert] = []

    for ip, count in counts.items():
        if count >= threshold:
            users = sorted({event.user for event in failures if event.ip == ip})
            alerts.append(Alert(
                rule_id="BRUTE_FORCE_SOURCE_IP",
                title="Potential brute-force attack from source IP",
                severity="HIGH",
                description=f"Source IP {ip} generated {count} authentication failures.",
                evidence={"ip": ip, "failure_count": count, "users": users},
            ))
    return alerts


def detect_repeated_user_failures(events: Iterable[LogEvent], threshold: int = 4) -> List[Alert]:
    failures = [event for event in events if event.event_type == "AUTH_FAILURE"]
    counts = Counter(event.user for event in failures)
    alerts: List[Alert] = []

    for user, count in counts.items():
        if count >= threshold:
            ips = sorted({event.ip for event in failures if event.user == user})
            alerts.append(Alert(
                rule_id="REPEATED_USER_FAILURES",
                title="Repeated authentication failures for user",
                severity="MEDIUM",
                description=f"User {user} had {count} authentication failures.",
                evidence={"user": user, "failure_count": count, "ips": ips},
            ))
    return alerts


def detect_blocked_country_access(events: Iterable[LogEvent], blocked_countries: Set[str] | None = None) -> List[Alert]:
    blocked_countries = blocked_countries or {"RU", "KP", "IR"}
    alerts: List[Alert] = []

    for event in events:
        if event.country in blocked_countries and event.event_type in {"AUTH_FAILURE", "AUTH_SUCCESS", "ACCESS_DENIED"}:
            alerts.append(Alert(
                rule_id="BLOCKED_COUNTRY_ACCESS",
                title="Access attempt from blocked country",
                severity="HIGH" if event.event_type == "AUTH_SUCCESS" else "MEDIUM",
                description=f"{event.event_type} observed from blocked country {event.country}.",
                evidence={"user": event.user, "ip": event.ip, "country": event.country, "event_type": event.event_type},
            ))
    return alerts


def detect_long_sessions(events: Iterable[LogEvent], max_duration_minutes: int = 480) -> List[Alert]:
    alerts: List[Alert] = []
    for event in events:
        if event.event_type == "SESSION_END" and event.duration_minutes and event.duration_minutes > max_duration_minutes:
            alerts.append(Alert(
                rule_id="LONG_RUNNING_SESSION",
                title="Long-running SSL-VPN session detected",
                severity="MEDIUM",
                description=f"Session {event.session} ran for {event.duration_minutes} minutes.",
                evidence={
                    "user": event.user,
                    "ip": event.ip,
                    "session": event.session,
                    "duration_minutes": event.duration_minutes,
                },
            ))
    return alerts


def detect_shared_source_ip(events: Iterable[LogEvent], threshold: int = 3) -> List[Alert]:
    ip_to_users = defaultdict(set)
    for event in events:
        if event.event_type == "AUTH_SUCCESS":
            ip_to_users[event.ip].add(event.user)

    alerts: List[Alert] = []
    for ip, users in ip_to_users.items():
        if len(users) >= threshold:
            alerts.append(Alert(
                rule_id="SHARED_SOURCE_IP",
                title="Multiple successful users from same source IP",
                severity="LOW",
                description=f"Source IP {ip} was used by {len(users)} users successfully.",
                evidence={"ip": ip, "users": sorted(users)},
            ))
    return alerts


def run_all_rules(events: List[LogEvent]) -> List[Alert]:
    alerts: List[Alert] = []
    alerts.extend(detect_brute_force_by_ip(events))
    alerts.extend(detect_repeated_user_failures(events))
    alerts.extend(detect_blocked_country_access(events))
    alerts.extend(detect_long_sessions(events))
    alerts.extend(detect_shared_source_ip(events))
    return alerts
