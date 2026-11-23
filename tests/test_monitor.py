import threading
from datetime import datetime, timezone
from sentinel.config import Config
from sentinel.models import AuthEvent
from sentinel.monitor import monitor
from sentinel.storage import Store
from test_ingest import _line


def test_monitor_detects_across_iterations_and_stops_cleanly(tmp_path):
    database = tmp_path / "monitor.db"
    source = tmp_path / "secure.log"
    source.write_text("".join(_line(i) for i in range(3)))
    config = Config(database=database, reference_year=2026, failed_login_threshold=5,
                    brute_force_threshold=20, brute_force_window_seconds=300,
                    success_after_failures_threshold=5, success_after_failures_window_seconds=900,
                    monitor_poll_seconds=1)
    stopping = threading.Event()
    waits = []
    def wait(_seconds):
        waits.append(1)
        if len(waits) == 1:
            with source.open("a") as handle:
                handle.write(_line(3) + _line(4))
        else:
            stopping.set()
    messages = []
    monitor(config, path=source, stop_event=stopping, wait=wait, output=messages.append)
    with Store(database) as store:
        assert len(store.query_events()) == 5
        assert any(a["rule_id"] == "repeated_failures" for a in store.query_alerts())
        state = store.checkpoint(f"file:{source.resolve()}")
        assert state["monitoring_state"] == "stopped"
    assert any("Suspicious activity detected" in message for message in messages)
    assert messages[-1] == "Monitoring stopped"


def test_monitor_unavailable_file_is_reported_without_crash(tmp_path):
    config = Config(database=tmp_path / "monitor.db", reference_year=2026, monitor_poll_seconds=1)
    stop = threading.Event()
    messages = []
    calls = []
    def wait(_seconds):
        calls.append(1)
        stop.set()
    monitor(config, path=tmp_path / "missing.log", stop_event=stop, wait=wait, output=messages.append)
    assert any("Source temporarily unavailable" in message for message in messages)


def test_journal_monitor_persists_cursor_and_resumes(tmp_path):
    config = Config(database=tmp_path / "journal.db", reference_year=2026, monitor_poll_seconds=1)
    stop = threading.Event()
    calls = []
    event = AuthEvent(datetime(2026, 1, 1, tzinfo=timezone.utc), "failure", "Failed password",
                      "alice", "192.0.2.5", message="Failed password")
    def factory(*, cursor):
        calls.append(cursor)
        if cursor is None:
            yield event, "cursor-1"
        else:
            stop.set()
    monitor(config, source="journal", stop_event=stop, wait=lambda _: None,
            journal_factory=factory, output=lambda _: None)
    assert calls == [None, "cursor-1"]
    with Store(config.database) as store:
        assert len(store.query_events()) == 1
        assert store.checkpoint("journal:system")["cursor"] == "cursor-1"
        assert store.checkpoint("journal:system")["monitoring_state"] == "stopped"
