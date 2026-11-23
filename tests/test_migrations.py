import sqlite3
from sentinel.storage import Store


def test_existing_phase4_database_is_migrated_without_losing_events(tmp_path):
    database = tmp_path / "old.db"
    conn = sqlite3.connect(database)
    conn.executescript("""
      CREATE TABLE schema_version(version INTEGER NOT NULL);
      INSERT INTO schema_version VALUES(1);
      CREATE TABLE events (
       id INTEGER PRIMARY KEY, event_key TEXT NOT NULL UNIQUE, timestamp_utc TEXT NOT NULL,
       timestamp_raw TEXT, host TEXT, service TEXT, event_type TEXT NOT NULL,
       username TEXT, source_ip TEXT, source_port INTEGER, message TEXT NOT NULL, raw_line TEXT NOT NULL,
       source_file TEXT, ingested_at_utc TEXT NOT NULL);
      INSERT INTO events(event_key,timestamp_utc,event_type,message,raw_line,ingested_at_utc)
      VALUES('legacy-key','2026-01-01T00:00:00+00:00','failure','legacy','legacy raw','2026-01-01T00:00:01+00:00');
    """)
    conn.close()
    with Store(database) as store:
        assert store.query_events()[0]["event_key"] == "legacy-key"
        assert store.query_events()[0]["metadata_json"] == "{}"
        assert store.checkpoint("new-source") is None
        assert store.conn.execute("PRAGMA table_info(source_checkpoints)").fetchall()
