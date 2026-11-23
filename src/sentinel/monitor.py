"""Operational polling monitor for authentication files and systemd journal."""
import hashlib
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from dataclasses import replace
from .config import Config
from .detectors.rules import detect
from .incremental import file_source_id, poll_file_source
from .journal import JournalCursorExpired, iter_journal_records
from .storage import Store

log = logging.getLogger("sentinel.monitor")


def _detect_and_persist(store: Store, config: Config) -> int:
    found = detect(store.all_events(), failed_threshold=config.failed_login_threshold,
                   brute_threshold=config.brute_force_threshold, brute_window=config.brute_force_window_seconds,
                   success_threshold=config.success_after_failures_threshold,
                   success_window=config.success_after_failures_window_seconds,
                   multiple_user_threshold=config.multiple_user_threshold,
                   multiple_ip_threshold=config.multiple_ip_threshold,
                   target_window=config.target_window_seconds)
    return sum(store.add_alert(alert) is not None for alert in found)


def _persist_journal_event(store: Store, event, cursor: str | None) -> bool:
    identity = f"journal:{cursor}" if cursor else hashlib.sha256(
        f"{event.metadata.get('_BOOT_ID')}|{event.metadata.get('__MONOTONIC_TIMESTAMP')}|{event.timestamp.isoformat()}|{event.raw_line}|{event.host}".encode()).hexdigest()
    event = replace(event, identity_key=identity)
    inserted = store.add_event(event, identity=identity, commit=False)
    source_id = "journal:system"
    store.save_checkpoint(source_id, cursor=cursor,
                          last_success=datetime.now(timezone.utc).isoformat(),
                          last_event=event.timestamp.isoformat(), error=None, commit=False)
    store.conn.commit()
    return inserted is not None


def monitor(config: Config, *, source: str | None = None, path: str | Path | None = None,
            stop_event: threading.Event | None = None, wait=None, journal_factory=None,
            output=print) -> None:
    """Run until stopped; tests inject wait/event and journal output."""
    config.validate()
    source = source or config.monitoring_source
    if source not in {"file", "journal"}:
        raise ValueError("source must be file or journal")
    stop = stop_event or threading.Event()
    wait_fn = wait or stop.wait
    output(f"Monitoring started · source={source}")
    source_id = "journal:system" if source == "journal" else f"file:{Path(path or config.auth_log_path).resolve()}"
    with Store(config.database) as store:
        store.set_monitoring_state(source_id, "running")
        store.conn.execute("UPDATE source_checkpoints SET error=NULL WHERE source_id=?", (source_id,))
        store.conn.commit()
    if source == "file":
        log_path = Path(path or config.auth_log_path)
        connected = False
        while not stop.is_set():
            try:
                with Store(config.database) as store:
                    batch = poll_file_source(log_path, store, reference_year=config.reference_year)
                    current_stat = log_path.stat()
                    store.set_monitoring_state(file_source_id(log_path, current_stat.st_dev, current_stat.st_ino), "running")
                    # Re-evaluate on every pass so a restart recovers detection
                    # work if shutdown occurred after event commit but before alert commit.
                    count = _detect_and_persist(store, config)
                if not connected:
                    output(f"Source connected · {log_path}")
                    connected = True
                for event in batch.events:
                    output(f"New authentication event · {event.event_type} · {event.timestamp.isoformat()}")
                if count:
                    output(f"Suspicious activity detected · {count} alert(s) persisted")
            except (OSError, ValueError) as exc:
                output(f"Source temporarily unavailable · {exc}")
                try:
                    with Store(config.database) as store:
                        store.set_source_error(f"file:{Path(path or config.auth_log_path).resolve()}", str(exc))
                except OSError:
                    log.exception("could not persist source error")
            if not stop.is_set():
                wait_fn(config.monitor_poll_seconds)
    else:
        factory = journal_factory or iter_journal_records
        with Store(config.database) as store:
            state = store.checkpoint("journal:system")
            cursor = state["cursor"] if state else None
        output("Source configured · systemd journal (journalctl JSON)")
        while not stop.is_set():
            try:
                # Recover detections if shutdown occurred after an event/cursor
                # commit but before the corresponding alert transaction.
                with Store(config.database) as store:
                    recovered = _detect_and_persist(store, config)
                if recovered:
                    output(f"Recovered detections · {recovered} alert(s) persisted")
                stream = factory(cursor=cursor, stop_event=stop) if journal_factory is None else factory(cursor=cursor)
                for event, next_cursor in stream:
                    if stop.is_set():
                        break
                    with Store(config.database) as store:
                        inserted = _persist_journal_event(store, event, next_cursor)
                        count = _detect_and_persist(store, config) if inserted else 0
                    cursor = next_cursor or cursor
                    if inserted:
                        output(f"New authentication event · {event.event_type} · {event.timestamp.isoformat()}")
                    if count:
                        output(f"Suspicious activity detected · {count} alert(s) persisted")
            except JournalCursorExpired as exc:
                message = f"Saved journal cursor is unavailable ({exc}); resuming from the current journal tail. Earlier events may have expired."
                output(message)
                cursor = None
                with Store(config.database) as store:
                    store.clear_journal_cursor("journal:system", message)
            except (OSError, RuntimeError) as exc:
                output(f"Source temporarily unavailable · {exc}")
                with Store(config.database) as store:
                    store.set_source_error("journal:system", str(exc))
            if not stop.is_set():
                wait_fn(config.monitor_poll_seconds)
    with Store(config.database) as store:
        store.set_monitoring_state(source_id, "stopped")
    output("Monitoring stopped")
