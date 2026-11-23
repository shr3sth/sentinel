"""Isolated synthetic end-to-end demonstration workflow."""
import json
import hashlib
from pathlib import Path
from .config import Config
from .ingest import ingest_file
from .reporting import export_report
from .storage import Store

MARKER = ".sentinel-demo-marker"
MARKER_TEXT = "SENTINEL synthetic demonstration directory; safe to reset with sentinel demo --reset.\n"
ARTIFACTS = ("demo.sqlite3", "synthetic-auth.log", "report.json", "report.csv", "demo-config.toml")


def _synthetic_log() -> str:
    rows = [
        "Jan 01 12:00:01 demo-host sshd[1001]: Failed password for demo-user from 192.0.2.44 port 2201 ssh2",
        "Jan 01 12:00:03 demo-host sshd[1002]: Failed password for demo-user from 192.0.2.44 port 2202 ssh2",
        "Jan 01 12:00:05 demo-host sshd[1003]: Failed password for demo-user from 192.0.2.44 port 2203 ssh2",
        "Jan 01 12:00:07 demo-host sshd[1004]: Failed password for demo-user from 192.0.2.44 port 2204 ssh2",
        "Jan 01 12:00:09 demo-host sshd[1005]: Failed password for demo-user from 192.0.2.44 port 2205 ssh2",
        "Jan 01 12:00:11 demo-host sshd[1006]: Failed password for demo-user from 192.0.2.44 port 2206 ssh2",
        "Jan 01 12:00:15 demo-host sshd[1007]: Accepted password for demo-user from 192.0.2.44 port 2207 ssh2",
    ]
    return "\n".join(rows) + "\n"


def _prepare_directory(directory: Path, reset: bool) -> None:
    if directory.is_symlink():
        raise ValueError("demo directory may not be a symbolic link")
    marker = directory / MARKER
    if marker.is_symlink():
        raise ValueError("demo marker may not be a symbolic link")
    if directory.exists():
        if not directory.is_dir():
            raise ValueError("demo path exists and is not a directory")
        if marker.exists():
            if marker.read_text(encoding="utf-8") != MARKER_TEXT:
                raise ValueError("demo marker does not match; refusing to reset this directory")
            if not reset:
                raise FileExistsError(f"demo data already exists in {directory}; pass --reset to rebuild the marked demo artifacts")
            for name in ARTIFACTS:
                for suffix in ("", "-wal", "-shm") if name.endswith(".sqlite3") else ("",):
                    artifact = directory / f"{name}{suffix}"
                    if artifact.is_file() or artifact.is_symlink():
                        artifact.unlink()
        elif any(directory.iterdir()):
            raise FileExistsError(f"{directory} is not an empty SENTINEL demo directory; refusing to overwrite it")
    else:
        directory.mkdir(parents=True, mode=0o700)
    if not marker.exists():
        with marker.open("x", encoding="utf-8") as handle:
            handle.write(MARKER_TEXT)


def run_demo(directory: str | Path | None = None, *, reset: bool = False, output=print) -> dict:
    """Create synthetic evidence in a separate, explicitly marked directory."""
    demo_dir = Path(directory or ".sentinel-demo").expanduser().absolute()
    _prepare_directory(demo_dir, reset)
    database = demo_dir / "demo.sqlite3"
    log_path = demo_dir / "synthetic-auth.log"
    config_path = demo_dir / "demo-config.toml"
    log_path.write_text(_synthetic_log(), encoding="utf-8")
    config_path.write_text(
        f"database = {json.dumps(str(database))}\nreference_year = 2026\n\n"
        "[detection]\nfailed_login_threshold = 5\nbrute_force_threshold = 6\n"
        "brute_force_window_seconds = 300\nsuccess_after_failures_threshold = 5\n"
        "success_after_failures_window_seconds = 900\n",
        encoding="utf-8")

    output("SENTINEL end-to-end demonstration · SYNTHETIC DATA ONLY")
    output("1/4 Created seven fixed-time SSH records using documentation-only IP 192.0.2.44.")
    config = Config(database=database, reference_year=2026, failed_login_threshold=5,
                    brute_force_threshold=6, brute_force_window_seconds=300,
                    success_after_failures_threshold=5, success_after_failures_window_seconds=900)
    result = ingest_file(log_path, config)
    output(f"2/4 Ingested {result['inserted']} events; {result['unrecognized']} records were unrecognized.")
    with Store(database) as store:
        fixed_time = "2026-01-01T12:01:00+00:00"
        for row in store.conn.execute("SELECT id,raw_line FROM events"):
            deterministic_key = hashlib.sha256(("sentinel-demo-event\0" + row["raw_line"]).encode()).hexdigest()
            store.conn.execute("UPDATE events SET event_key=?,ingested_at_utc=? WHERE id=?",
                               (deterministic_key, fixed_time, row["id"]))
        store.conn.execute("UPDATE alerts SET created_at_utc=?", (fixed_time,))
        store.conn.execute("UPDATE source_checkpoints SET generation='sentinel-demo-v1',last_success_utc=?,updated_at_utc=?",
                           (fixed_time, fixed_time))
        store.conn.commit()
        alerts = store.query_alerts()
        ids = [int(row["id"]) for row in alerts]
        evidence_count = sum(len(store.evidence(alert_id)) for alert_id in ids)
        export_report(store, ids, demo_dir / "report.json", "json")
        export_report(store, ids, demo_dir / "report.csv", "csv")
        rule_names = sorted({row["rule_id"] for row in alerts})
    output(f"3/4 Generated {len(alerts)} alert(s): {', '.join(rule_names) or 'none'}.")
    output(f"4/4 Linked {evidence_count} evidence records and wrote JSON/CSV reports in {demo_dir}.")
    output(f"Dashboard: SENTINEL_CONFIG={config_path} streamlit run dashboard/app.py")
    output("Run `sentinel demo --reset` to rebuild only the marked synthetic demo artifacts.")
    return {"directory": demo_dir, "database": database, "config": config_path,
            "events": result["inserted"], "alerts": len(alerts), "evidence": evidence_count,
            "rules": rule_names}
