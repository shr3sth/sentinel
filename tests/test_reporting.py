import json
import csv
import stat
import pytest
from sentinel.storage import Store
from sentinel.reporting import export_report
from sentinel.models import AuthEvent
from datetime import datetime, timezone


def test_report_exports_alert_and_evidence(tmp_path):
    db = tmp_path / "db.sqlite3"
    with Store(db) as store:
        event = AuthEvent(datetime(2026, 1, 1, tzinfo=timezone.utc), "failure", "raw", "alice", "192.0.2.4")
        store.add_event(event)
        from sentinel.models import Alert
        alert = Alert("test", "Test alert", "low", event.timestamp, event.timestamp, "reason", [event])
        alert_id = store.add_alert(alert)
        destination = tmp_path / "report.json"
        export_report(store, [alert_id], destination)
        csv_destination = tmp_path / "report.csv"
        export_report(store, [alert_id], csv_destination, "csv")
    data = json.loads(destination.read_text())
    assert data[0]["alert"]["summary"] == "reason"
    assert data[0]["evidence"][0]["raw_line"] == "raw"
    with csv_destination.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1 and rows[0]["event_id"]


def test_csv_escapes_spreadsheet_formulas_in_raw_lines(tmp_path):
    db = tmp_path / "db.sqlite3"
    with Store(db) as store:
        event = AuthEvent(datetime(2026, 1, 1, tzinfo=timezone.utc), "failure", "=HYPERLINK(\"x\")", "alice", "192.0.2.4")
        store.add_event(event)
        from sentinel.models import Alert
        alert_id = store.add_alert(Alert("test", "Test alert", "low", event.timestamp, event.timestamp, "reason", [event]))
        destination = tmp_path / "report.csv"
        export_report(store, [alert_id], destination, "csv")
    with destination.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["raw_line"].startswith("'=HYPERLINK")


def test_report_export_refuses_symlink_destinations(tmp_path):
    target = tmp_path / "keep.txt"
    target.write_text("leave unchanged")
    destination = tmp_path / "report.json"
    destination.symlink_to(target)
    with Store(tmp_path / "state.db") as store:
        with pytest.raises(OSError):
            export_report(store, [], destination, "json")
    assert target.read_text() == "leave unchanged"


def test_new_report_file_has_private_permissions(tmp_path):
    destination = tmp_path / "private.json"
    with Store(tmp_path / "state.db") as store:
        export_report(store, [], destination)
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
