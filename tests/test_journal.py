import io
import json
import os
import threading
from datetime import datetime, timezone
import pytest
from sentinel.journal import JournalCursorExpired, journalctl_command, parse_journal_record, iter_journal_records


def record(**overrides):
    value = {"__REALTIME_TIMESTAMP": "1790000000123456", "__CURSOR": "s=cursor", "_HOSTNAME": "fedora-test",
             "_SYSTEMD_UNIT": "sshd.service", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Failed password for alice from 192.0.2.8 port 22 ssh2"}
    value.update(overrides)
    return value


def test_parse_journal_ssh_json_and_keep_metadata():
    event = parse_journal_record(json.dumps(record(_BOOT_ID="boot-id", PRIORITY="4")))
    assert event.event_type == "failure"
    assert event.username == "alice" and event.source_ip == "192.0.2.8"
    assert event.timestamp == datetime(2026, 9, 21, 14, 13, 20, 123456, tzinfo=timezone.utc)
    assert event.metadata["__CURSOR"] == "s=cursor"


@pytest.mark.parametrize("value", ["not json", "{}", json.dumps({"MESSAGE": "unrelated", "__REALTIME_TIMESTAMP": "1", "SYSLOG_IDENTIFIER": "kernel"}),
                                    json.dumps(record(__REALTIME_TIMESTAMP="bad")), json.dumps(record(MESSAGE=None))])
def test_invalid_missing_and_unrelated_journal_records(value):
    assert parse_journal_record(value) is None


def test_ssh_like_service_name_does_not_pass_service_filter():
    assert parse_journal_record(record(SYSLOG_IDENTIFIER="not-sshd-helper", _SYSTEMD_UNIT="helper.service")) is None


def test_journal_byte_array_message_is_normalized_and_malformed_fields_are_ignored():
    message = "Failed password for alice from 192.0.2.8 port 22 ssh2"
    event = parse_journal_record(record(MESSAGE=list(message.encode("utf-8"))))
    assert event is not None and event.message == message
    assert parse_journal_record(record(__REALTIME_TIMESTAMP=[])) is None
    assert parse_journal_record(record(MESSAGE={"unexpected": "object"})) is None


def test_journalctl_adapter_uses_safe_argument_list_and_mock_output():
    assert journalctl_command("cursor one")[-1] == "--after-cursor=cursor one"
    class Process:
        stdout = io.StringIO(json.dumps(record()) + "\n")
        stderr = io.StringIO("")
        def wait(self, timeout=None): return 0
        def poll(self): return 0
    called = {}
    def fake(args, **kwargs):
        called["args"] = args
        return Process()
    rows = list(iter_journal_records(cursor="abc", popen=fake))
    assert len(rows) == 1 and rows[0][1] == "s=cursor"
    assert isinstance(called["args"], list) and "--after-cursor=abc" in called["args"]


def test_missing_journalctl_is_reported():
    def missing(*args, **kwargs):
        raise FileNotFoundError("journalctl")
    with pytest.raises(FileNotFoundError):
        list(iter_journal_records(popen=missing))


def test_expired_cursor_error_is_typed_for_recovery():
    class Process:
        stdout = io.StringIO("")
        stderr = io.StringIO("Failed to seek to cursor: Invalid argument")
        def wait(self, timeout=None): return 1
        def poll(self): return 1
    with pytest.raises(JournalCursorExpired):
        list(iter_journal_records(cursor="expired", popen=lambda *a, **k: Process()))


def test_journal_stream_terminates_subprocess_when_stop_is_requested():
    read_fd, write_fd = os.pipe()
    os.close(write_fd)
    stop = threading.Event()
    stop.set()
    class Process:
        stdout = os.fdopen(read_fd, "rb")
        stderr = io.StringIO("")
        code = None
        def poll(self): return self.code
        def terminate(self): self.code = 0
        def wait(self, timeout=None): return self.code
    process = Process()
    assert list(iter_journal_records(popen=lambda *a, **k: process, stop_event=stop)) == []
    assert process.poll() == 0
