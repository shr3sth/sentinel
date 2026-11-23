"""Export selected alerts and supporting evidence as JSON or CSV."""
import csv
import json
import os
import stat
from pathlib import Path
from .storage import Store


def _csv_safe(value):
    """Prevent spreadsheet applications from evaluating untrusted log text."""
    if isinstance(value, str) and value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _open_report(destination: Path):
    """Open a private regular report file without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(destination, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("report destination must be a regular file")
        return os.fdopen(descriptor, "w", encoding="utf-8", newline="")
    except Exception:
        os.close(descriptor)
        raise


def export_report(store: Store, alert_ids: list[int], destination: str | Path, fmt: str = "json") -> None:
    records = []
    for aid in alert_ids:
        alert = store.conn.execute("SELECT * FROM alerts WHERE id=?",(aid,)).fetchone()
        if alert:
            records.append({"alert": dict(alert), "evidence": [dict(row) for row in store.evidence(aid)]})
    dest = Path(destination)
    if fmt == "json":
        with _open_report(dest) as handle:
            handle.write(json.dumps(records, indent=2, ensure_ascii=False))
    elif fmt == "csv":
        with _open_report(dest) as handle:
            writer = csv.DictWriter(handle, fieldnames=["alert_id","rule_id","severity","status","summary","event_id","timestamp_utc","event_type","username","source_ip","raw_line"])
            writer.writeheader()
            for rec in records:
                for event in rec["evidence"] or [{}]:
                    row = {"alert_id":rec["alert"]["id"], "rule_id":rec["alert"]["rule_id"],
                           "severity":rec["alert"]["severity"], "status":rec["alert"]["status"],
                           "summary":rec["alert"]["summary"], "event_id":event.get("id"),
                           "timestamp_utc":event.get("timestamp_utc"), "event_type":event.get("event_type"),
                           "username":event.get("username"), "source_ip":event.get("source_ip"),
                           "raw_line":event.get("raw_line")}
                    writer.writerow({key: _csv_safe(value) for key, value in row.items()})
    else:
        raise ValueError("format must be json or csv")
