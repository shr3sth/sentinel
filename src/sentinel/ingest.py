"""Coordinate file parsing, event persistence, detection, and alert storage."""
from pathlib import Path
from .config import Config
from .detectors.rules import detect
from .incremental import poll_file_source
from .storage import Store


def ingest_file(path: str | Path, config: Config) -> dict[str, int]:
    config.validate()
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"authentication log is not a regular file: {source}")
    with Store(config.database) as store:
        batch = poll_file_source(source, store, reference_year=config.reference_year)
        # Detection always evaluates the durable event history, so separate
        # ingestion runs contribute to the same timestamp windows.
        events = store.all_events()
        alerts = detect(events, failed_threshold=config.failed_login_threshold,
                        brute_threshold=config.brute_force_threshold, brute_window=config.brute_force_window_seconds,
                        success_threshold=config.success_after_failures_threshold,
                        success_window=config.success_after_failures_window_seconds,
                        multiple_user_threshold=config.multiple_user_threshold,
                        multiple_ip_threshold=config.multiple_ip_threshold,
                        target_window=config.target_window_seconds)
        saved = sum(store.add_alert(alert) is not None for alert in alerts)
    return {"parsed": batch.parsed, "inserted": batch.inserted, "unrecognized": batch.unrecognized, "alerts": saved}
