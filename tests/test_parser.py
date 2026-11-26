from datetime import timezone
from pathlib import Path
from sentinel.parser import parse_line


def test_parse_failure_and_success():
    failed = parse_line("Nov 22 10:00:00 host sshd[1]: Failed password for alice from 198.51.100.2 port 22 ssh2", reference_year=2026)
    assert failed and failed.event_type == "failure"
    assert failed.username == "alice" and failed.source_ip == "198.51.100.2"
    assert failed.timestamp.tzinfo == timezone.utc
    success = parse_line("Nov 22 10:00:00 host sshd: Accepted publickey for bob from 2001:db8::2 port 2222 ssh2", reference_year=2026)
    assert success and success.event_type == "success" and success.source_port == 2222


def test_unknown_and_ambiguous_lines_are_ignored():
    assert parse_line("not a syslog record", reference_year=2026) is None
    assert parse_line("Nov 22 10:00:00 host sshd: Failed password for a from 1.2.3.4 port 22", reference_year=None) is None


def test_malformed_incomplete_and_invalid_calendar_records_are_ignored():
    assert parse_line("Jan 01 12:00:00 host sshd[1]: Failed password", reference_year=2026) is None
    assert parse_line("Feb 30 12:00:00 host sshd[1]: Failed password for alice from 192.0.2.1 port 22", reference_year=2026) is None
    assert parse_line("Jan 01 12:00:00 host sshd[1]: Failed password for alice from 192.0.2.1 port 22") is None


def test_parser_preserves_crlf_content_without_line_terminator():
    event = parse_line("Jan 02 03:04:05 host sshd[10]: Failed password for bob from 192.0.2.9 port 22 ssh2\r\n", reference_year=2026)
    assert event is not None
    assert event.raw_line.endswith("ssh2")
    assert event.timestamp.isoformat() == "2026-01-02T03:04:05+00:00"


def test_all_auth_fixture_entries_parse_with_expected_fields():
    fixture = Path(__file__).parent / "fixtures" / "auth.log"
    lines = fixture.read_text().splitlines()
    events = [parse_line(line, reference_year=2026, source_file=fixture.name) for line in lines]
    assert len(events) == 16
    assert all(events)
    assert sum(event.event_type == "failure" for event in events) == 15
    assert sum(event.event_type == "success" for event in events) == 1
    assert events[0].username == "alice" and events[0].source_ip == "198.51.100.10"
    assert events[5].event_type == "success"
    assert events[6].username == "guest" and events[6].source_ip == "203.0.113.50"
