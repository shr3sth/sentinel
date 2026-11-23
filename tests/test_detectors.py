from datetime import datetime, timedelta, timezone
from sentinel.models import AuthEvent
from sentinel.detectors.rules import detect


def event(minutes: int, seconds: int, kind="failure", user="alice", ip="192.0.2.1"):
    stamp = datetime(2026, 1, 1, 0, minutes, seconds, tzinfo=timezone.utc)
    return AuthEvent(stamp, kind, f"{stamp.isoformat()} {kind} {user} {ip}", user, ip)


def test_rules_report_evidence_and_respect_thresholds():
    events = [event(0, i * 10) for i in range(5)] + [event(1, 0, "success")]
    alerts = detect(events, failed_threshold=5, brute_threshold=5, brute_window=120,
                    success_threshold=5, success_window=120)
    assert {a.rule_id for a in alerts} == {"repeated_failures", "brute_force_burst", "success_after_failures"}
    success_alert = next(a for a in alerts if a.rule_id == "success_after_failures")
    assert len(success_alert.evidence) == 6
    assert all(a.summary and a.severity in {"low", "medium", "high", "critical"} for a in alerts)
    assert detect(events[:4], failed_threshold=5, brute_threshold=5, success_threshold=5) == []


def test_brute_force_window_excludes_old_events():
    assert not any(a.rule_id == "brute_force_burst" for a in detect(
        [event(0, 0), event(0, 10), event(2, 0)], brute_threshold=3, brute_window=30))


def test_password_spray_and_distributed_account_rules_are_window_scoped():
    events = [event(0, 0, user="alice", ip="192.0.2.10"),
              event(0, 10, user="bob", ip="192.0.2.10"),
              event(0, 20, user="carol", ip="192.0.2.10"),
              event(0, 30, user="target", ip="198.51.100.1"),
              event(0, 40, user="target", ip="198.51.100.2"),
              event(0, 50, user="target", ip="198.51.100.3")]
    alerts = detect(events, failed_threshold=99, brute_threshold=99,
                    multiple_user_threshold=3, multiple_ip_threshold=3, target_window=60)
    assert {a.rule_id for a in alerts} == {"multiple_users_from_ip", "multiple_ips_for_user"}
    assert all(a.severity == "medium" and len(a.evidence) == 3 for a in alerts)


def test_slow_activity_does_not_trigger_burst_threshold():
    events = [event(0, 0), event(0, 10), event(1, 0), event(1, 10)]
    assert not detect(events, failed_threshold=4, brute_threshold=4, brute_window=30)
