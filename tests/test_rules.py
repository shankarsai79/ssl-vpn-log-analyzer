from src.log_parser import parse_lines
from src.rules import (
    detect_blocked_country_access,
    detect_brute_force_by_ip,
    detect_long_sessions,
    detect_repeated_user_failures,
    detect_shared_source_ip,
)


def test_detect_brute_force_by_ip():
    events = parse_lines([
        "2026-06-01T10:00:01Z AUTH_FAILURE user=admin ip=203.0.113.10 country=RU reason=invalid_password",
        "2026-06-01T10:00:02Z AUTH_FAILURE user=admin ip=203.0.113.10 country=RU reason=invalid_password",
        "2026-06-01T10:00:03Z AUTH_FAILURE user=admin ip=203.0.113.10 country=RU reason=invalid_password",
    ])
    alerts = detect_brute_force_by_ip(events, threshold=3)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "BRUTE_FORCE_SOURCE_IP"
    assert alerts[0].severity == "HIGH"


def test_detect_repeated_user_failures():
    events = parse_lines([
        "2026-06-01T10:00:01Z AUTH_FAILURE user=test ip=198.51.100.1 country=US reason=invalid_password",
        "2026-06-01T10:00:02Z AUTH_FAILURE user=test ip=198.51.100.2 country=US reason=invalid_password",
        "2026-06-01T10:00:03Z AUTH_FAILURE user=test ip=198.51.100.3 country=US reason=invalid_password",
    ])
    alerts = detect_repeated_user_failures(events, threshold=3)
    assert len(alerts) == 1
    assert alerts[0].evidence["user"] == "test"


def test_detect_blocked_country_access():
    events = parse_lines([
        "2026-06-01T11:12:00Z AUTH_SUCCESS user=contractor ip=192.0.2.45 country=KP session=sess-1005",
    ])
    alerts = detect_blocked_country_access(events, blocked_countries={"KP"})
    assert len(alerts) == 1
    assert alerts[0].severity == "HIGH"


def test_detect_long_sessions():
    events = parse_lines([
        "2026-06-01T20:30:00Z SESSION_END user=dev ip=172.16.10.9 country=IN session=sess-1002 duration=610",
    ])
    alerts = detect_long_sessions(events, max_duration_minutes=480)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "LONG_RUNNING_SESSION"


def test_detect_shared_source_ip():
    events = parse_lines([
        "2026-06-01T10:20:02Z AUTH_SUCCESS user=developer1 ip=172.16.10.9 country=IN session=sess-1002",
        "2026-06-01T10:21:14Z AUTH_SUCCESS user=developer2 ip=172.16.10.9 country=IN session=sess-1003",
        "2026-06-01T10:22:43Z AUTH_SUCCESS user=developer3 ip=172.16.10.9 country=IN session=sess-1004",
    ])
    alerts = detect_shared_source_ip(events, threshold=3)
    assert len(alerts) == 1
    assert len(alerts[0].evidence["users"]) == 3
