"""SQLite persistence for events, alerts, and evidence links."""
import hashlib
import json
import os
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path
from .models import Alert, AuthEvent

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS schema_version(version INTEGER NOT NULL);
INSERT INTO schema_version SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM schema_version);
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY, event_key TEXT NOT NULL UNIQUE, timestamp_utc TEXT NOT NULL,
 timestamp_raw TEXT, host TEXT, service TEXT, event_type TEXT NOT NULL CHECK(event_type IN ('success','failure')),
 username TEXT, source_ip TEXT, source_port INTEGER, message TEXT NOT NULL, raw_line TEXT NOT NULL,
 source_file TEXT, ingested_at_utc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_events_type_user_ip ON events(event_type,username,source_ip);
CREATE TABLE IF NOT EXISTS alerts (
 id INTEGER PRIMARY KEY, alert_key TEXT NOT NULL UNIQUE, rule_id TEXT NOT NULL, title TEXT NOT NULL,
 severity TEXT NOT NULL, created_at_utc TEXT NOT NULL, window_start_utc TEXT NOT NULL, window_end_utc TEXT NOT NULL,
 username TEXT, source_ip TEXT, summary TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', metadata_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_alerts_status_severity ON alerts(status,severity);
CREATE TABLE IF NOT EXISTS alert_events (
 alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
 event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
 evidence_role TEXT NOT NULL DEFAULT 'supporting', PRIMARY KEY(alert_id,event_id,evidence_role));
CREATE TABLE IF NOT EXISTS source_checkpoints (
 source_id TEXT PRIMARY KEY, device INTEGER, inode INTEGER, offset_bytes INTEGER NOT NULL DEFAULT 0,
 pending BLOB NOT NULL DEFAULT X'', marker BLOB NOT NULL DEFAULT X'', generation TEXT, cursor TEXT, last_success_utc TEXT, last_event_utc TEXT,
 error TEXT, monitoring_state TEXT NOT NULL DEFAULT 'stopped', updated_at_utc TEXT NOT NULL);
"""


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


class Store:
    def __init__(self, database: str | Path):
        self.database = str(Path(database).expanduser()) if str(database) != ":memory:" else ":memory:"
        if self.database != ":memory:":
            database_path = Path(self.database)
            try:
                descriptor = os.open(database_path, os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            except FileExistsError:
                # SQLite follows symlinks when opening a database. Reject them
                # (and other special files) before handing the path to SQLite.
                try:
                    mode = database_path.lstat().st_mode
                except FileNotFoundError:
                    # Another process may have removed the file after the
                    # exclusive-create check. Let SQLite report the race.
                    mode = None
                if mode is not None and not stat.S_ISREG(mode):
                    raise ValueError("SQLite database path must be a regular file, not a symlink or special file")
            else:
                os.close(descriptor)
                if not stat.S_ISREG(database_path.lstat().st_mode):
                    raise ValueError("SQLite database path must be a regular file")
        self.conn = sqlite3.connect(self.database, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=10000")
        self.conn.executescript(SCHEMA)
        self._ensure_column("events", "metadata_json", "TEXT NOT NULL DEFAULT '{}' ")
        self._ensure_column("source_checkpoints", "marker", "BLOB NOT NULL DEFAULT X''")
        self._ensure_column("source_checkpoints", "monitoring_state", "TEXT NOT NULL DEFAULT 'stopped'")
        self._ensure_column("source_checkpoints", "generation", "TEXT")

    def _ensure_column(self, table: str, name: str, declaration: str) -> None:
        columns = {row["name"] for row in self.conn.execute(f"PRAGMA table_info({table})")}
        if name in columns:
            return
        try:
            self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")
            self.conn.commit()
        except sqlite3.OperationalError:
            # Concurrent first opens may both observe a missing migration column.
            columns = {row["name"] for row in self.conn.execute(f"PRAGMA table_info({table})")}
            if name not in columns:
                raise

    def close(self) -> None:
        self.conn.close()

    def add_event(self, event: AuthEvent, *, identity: str | None = None, commit: bool = True) -> int | None:
        # Ingestion supplies a content fingerprint plus physical line number. This
        # distinguishes identical attempts on different lines while making an
        # exact file re-ingestion idempotent, even if the file was renamed.
        key = identity or hashlib.sha256((event.raw_line + "\0" + (event.source_file or "")).encode()).hexdigest()
        cur = self.conn.execute("""INSERT OR IGNORE INTO events(event_key,timestamp_utc,timestamp_raw,host,service,event_type,username,source_ip,source_port,message,raw_line,source_file,ingested_at_utc,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (key,_iso(event.timestamp),event.timestamp_raw,event.host,event.service,event.event_type,event.username,event.source_ip,event.source_port,event.message,event.raw_line,event.source_file,_iso(datetime.now(timezone.utc)),json.dumps(event.metadata,sort_keys=True)))
        if commit:
            self.conn.commit()
        return cur.lastrowid if cur.rowcount == 1 else None

    def add_alert(self, alert: Alert) -> int | None:
        first = min(alert.evidence, key=lambda e: e.timestamp) if alert.evidence else None
        # Stable per rule and correlation dimensions, anchored to the earliest
        # evidence event. Later evidence updates the same incident.
        keydata = f"{alert.rule_id}|{alert.username}|{alert.source_ip}|{first.timestamp.isoformat() if first else alert.window_start.isoformat()}"
        key = hashlib.sha256(keydata.encode()).hexdigest()
        cur = self.conn.execute("""INSERT OR IGNORE INTO alerts(alert_key,rule_id,title,severity,created_at_utc,window_start_utc,window_end_utc,username,source_ip,summary,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",(key,alert.rule_id,alert.title,alert.severity,_iso(datetime.now(timezone.utc)),_iso(alert.window_start),_iso(alert.window_end),alert.username,alert.source_ip,alert.summary,json.dumps(alert.metadata,sort_keys=True)))
        if cur.rowcount == 1:
            aid = cur.lastrowid
            created = True
        else:
            created = False
            row = self.conn.execute("SELECT id FROM alerts WHERE alert_key=?", (key,)).fetchone()
            if row is None and alert.evidence:
                evidence_ids = [self.event_id(ev) for ev in alert.evidence]
                evidence_ids = [eid for eid in evidence_ids if eid]
                if evidence_ids:
                    placeholders = ",".join("?" for _ in evidence_ids)
                    row = self.conn.execute(
                        f"SELECT a.id FROM alerts a JOIN alert_events ae ON ae.alert_id=a.id "
                        f"WHERE a.rule_id=? AND a.username IS ? AND a.source_ip IS ? AND ae.event_id IN ({placeholders}) "
                        "ORDER BY a.created_at_utc LIMIT 1",
                        [alert.rule_id, alert.username, alert.source_ip, *evidence_ids]).fetchone()
                    if row:
                        self.conn.execute("UPDATE alerts SET alert_key=? WHERE id=?", (key, row["id"]))
            if row is None:
                self.conn.rollback()
                return None
            aid = row["id"]
            # Status is deliberately omitted: a resolved/false-positive incident
            # stays in that state when additional evidence is correlated.
            self.conn.execute("UPDATE alerts SET severity=?,window_start_utc=?,window_end_utc=?,summary=?,metadata_json=? WHERE id=?",
                              (alert.severity,_iso(min(alert.window_start, datetime.fromisoformat(self.conn.execute("SELECT window_start_utc FROM alerts WHERE id=?", (aid,)).fetchone()[0]))),
                               _iso(max(alert.window_end, datetime.fromisoformat(self.conn.execute("SELECT window_end_utc FROM alerts WHERE id=?", (aid,)).fetchone()[0]))),
                               alert.summary,json.dumps(alert.metadata,sort_keys=True),aid))
        for ev in alert.evidence:
            eid = self.event_id(ev)
            if eid:
                role = "subsequent_success" if ev.event_type == "success" else "supporting_failure"
                self.conn.execute("INSERT OR IGNORE INTO alert_events VALUES(?,?,?)",(aid,eid,role))
        self.conn.commit()
        return aid if created else None

    def event_id(self, event: AuthEvent) -> int | None:
        key = event.identity_key or hashlib.sha256((event.raw_line + "\0" + (event.source_file or "")).encode()).hexdigest()
        row = self.conn.execute("SELECT id FROM events WHERE event_key=?",(key,)).fetchone()
        return row["id"] if row else None

    def query_events(self, limit: int = 5000) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM events ORDER BY timestamp_utc LIMIT ?",(limit,)))

    def all_events(self) -> list[AuthEvent]:
        rows = self.conn.execute("SELECT * FROM events ORDER BY timestamp_utc,id")
        return [AuthEvent(datetime.fromisoformat(r["timestamp_utc"]), r["event_type"], r["raw_line"],
                          r["username"], r["source_ip"], r["source_port"], r["host"], r["service"],
                          r["message"], r["source_file"], r["timestamp_raw"], r["event_key"],
                          json.loads(r["metadata_json"] or "{}")) for r in rows]

    def checkpoint(self, source_id: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM source_checkpoints WHERE source_id=?", (source_id,)).fetchone()

    def file_checkpoints(self, source_prefix: str) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM source_checkpoints WHERE source_id=? OR substr(source_id,1,?)=? ORDER BY updated_at_utc DESC",
                                      (source_prefix[:-1], len(source_prefix), source_prefix)))

    def legacy_event_counts(self, source_names: tuple[str, ...]) -> dict[tuple[str, str], int]:
        """Count pre-checkpoint event identities for safe first-run adoption."""
        placeholders = ",".join("?" for _ in source_names)
        rows = self.conn.execute(
            f"SELECT raw_line,timestamp_utc,COUNT(*) AS n FROM events WHERE source_file IN ({placeholders}) GROUP BY raw_line,timestamp_utc",
            source_names)
        return {(row["raw_line"], row["timestamp_utc"]): row["n"] for row in rows}

    def set_monitoring_state(self, source_id: str, state: str) -> None:
        now = _iso(datetime.now(timezone.utc))
        cur = self.conn.execute("UPDATE source_checkpoints SET monitoring_state=?,updated_at_utc=? WHERE source_id=?",
                                (state, now, source_id))
        if cur.rowcount == 0:
            self.save_checkpoint(source_id, monitoring_state=state)
        else:
            self.conn.commit()

    def set_source_error(self, source_id: str, error: str | None) -> None:
        cur = self.conn.execute("UPDATE source_checkpoints SET error=?,updated_at_utc=? WHERE source_id=?",
                                (error, _iso(datetime.now(timezone.utc)), source_id))
        if cur.rowcount == 0:
            self.save_checkpoint(source_id, error=error)
        else:
            self.conn.commit()

    def clear_journal_cursor(self, source_id: str, error: str) -> None:
        self.conn.execute("UPDATE source_checkpoints SET cursor=NULL,error=?,updated_at_utc=? WHERE source_id=?",
                          (error, _iso(datetime.now(timezone.utc)), source_id))
        self.conn.commit()

    def save_checkpoint(self, source_id: str, *, device=None, inode=None, offset_bytes=0, pending=b"", marker=b"", generation=None, cursor=None,
                        last_success=None, last_event=None, error=None, monitoring_state=None, commit=True) -> None:
        self.conn.execute("""INSERT INTO source_checkpoints(source_id,device,inode,offset_bytes,pending,marker,generation,cursor,last_success_utc,last_event_utc,error,monitoring_state,updated_at_utc)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,COALESCE(?, 'stopped'),?) ON CONFLICT(source_id) DO UPDATE SET device=excluded.device,inode=excluded.inode,
            offset_bytes=excluded.offset_bytes,pending=excluded.pending,marker=excluded.marker,generation=COALESCE(excluded.generation,source_checkpoints.generation),cursor=COALESCE(excluded.cursor,source_checkpoints.cursor),
            last_success_utc=COALESCE(excluded.last_success_utc,source_checkpoints.last_success_utc),
            last_event_utc=COALESCE(excluded.last_event_utc,source_checkpoints.last_event_utc),error=excluded.error,
            monitoring_state=COALESCE(excluded.monitoring_state,source_checkpoints.monitoring_state),updated_at_utc=excluded.updated_at_utc""",
            (source_id,device,inode,offset_bytes,pending,marker,generation,cursor,last_success,last_event,error,monitoring_state,_iso(datetime.now(timezone.utc))))
        if commit:
            self.conn.commit()

    def query_alerts(self, *, status: str | None = None, severity: str | None = None) -> list[sqlite3.Row]:
        sql, args = "SELECT * FROM alerts", []
        clauses = []
        if status:
            clauses.append("status=?"); args.append(status)
        if severity:
            clauses.append("severity=?"); args.append(severity)
        if clauses: sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at_utc DESC"
        return list(self.conn.execute(sql,args))

    def evidence(self, alert_id: int) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT e.*,ae.evidence_role FROM events e JOIN alert_events ae ON e.id=ae.event_id WHERE ae.alert_id=? ORDER BY e.timestamp_utc",(alert_id,)))

    def set_status(self, alert_id: int, status: str) -> None:
        if status not in {"open", "investigating", "resolved", "false_positive"}:
            raise ValueError("unsupported alert status")
        self.conn.execute("UPDATE alerts SET status=? WHERE id=?",(status,alert_id)); self.conn.commit()

    def __enter__(self): return self
    def __exit__(self, *_): self.close()
