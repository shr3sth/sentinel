"""Append-safe polling for a single syslog authentication file."""
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import uuid
from pathlib import Path
from .parser import parse_line
from .storage import Store
from .storage import _iso


@dataclass
class FileBatch:
    parsed: int = 0
    inserted: int = 0
    unrecognized: int = 0
    events: list = None

    def __post_init__(self):
        if self.events is None:
            self.events = []


def poll_file(path: str | Path, store: Store, *, reference_year: int | None) -> FileBatch:
    """Read complete appended lines and atomically commit events with offset."""
    source = Path(path)
    source_id = f"file:{source.resolve()}"
    stat = source.stat()
    saved = store.checkpoint(source_id)
    legacy_counts = store.legacy_event_counts((source.name, str(source))) if saved is None else {}
    offset = saved["offset_bytes"] if saved else 0
    pending = bytes(saved["pending"] or b"") if saved else b""
    marker = bytes(saved["marker"] or b"") if saved else b""
    generation = saved["generation"] if saved else None
    same_object = bool(saved and saved["device"] == stat.st_dev and saved["inode"] == stat.st_ino)
    if not same_object or stat.st_size < offset:
        offset, pending, marker = 0, b"", b""
        generation = uuid.uuid4().hex
    elif offset and marker:
        with source.open("rb") as handle:
            handle.seek(max(0, offset - len(marker)))
            if handle.read(min(offset, len(marker))) != marker:
                offset, pending, marker = 0, b"", b""
                generation = uuid.uuid4().hex
    if not generation:
        generation = uuid.uuid4().hex

    with source.open("rb") as handle:
        handle.seek(offset)
        chunk = handle.read()
    combined = pending + chunk
    lines = combined.splitlines(keepends=True)
    complete = [line for line in lines if line.endswith(b"\n")]
    tail = b"" if not lines or lines[-1].endswith(b"\n") else lines[-1]
    batch = FileBatch()
    line_offset = offset - len(pending)
    now = datetime.now(timezone.utc).isoformat()
    last_event = None
    try:
        for raw in complete:
            text = raw.decode("utf-8", errors="replace")
            event = parse_line(text, reference_year=reference_year, source_file=str(source))
            if event is not None:
                batch.parsed += 1
                key = hashlib.sha256(f"{stat.st_dev}:{stat.st_ino}:{generation}:{line_offset}".encode()).hexdigest()
                event = replace(event, identity_key=key)
                legacy_key = (event.raw_line, _iso(event.timestamp))
                if legacy_counts.get(legacy_key, 0):
                    legacy_counts[legacy_key] -= 1
                elif store.add_event(event, identity=key, commit=False):
                    batch.inserted += 1
                    batch.events.append(event)
                last_event = event.timestamp.isoformat()
            else:
                batch.unrecognized += 1
            line_offset += len(raw)
        end_offset = offset + len(chunk)
        new_marker_size = min(64, end_offset)
        with source.open("rb") as handle:
            handle.seek(end_offset - new_marker_size)
            new_marker = handle.read(new_marker_size)
        store.save_checkpoint(source_id, device=stat.st_dev, inode=stat.st_ino,
                              offset_bytes=end_offset, pending=tail, marker=new_marker,
                              generation=generation,
                              last_success=now, last_event=last_event, error=None, commit=False)
        store.conn.commit()
    except Exception:
        store.conn.rollback()
        raise
    return batch
