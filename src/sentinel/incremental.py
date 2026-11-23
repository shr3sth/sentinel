"""Append-safe polling for a single syslog authentication file."""
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import os
import uuid
from pathlib import Path
from .parser import parse_line
from .models import AuthEvent
from .storage import Store
from .storage import _iso


@dataclass
class FileBatch:
    parsed: int = 0
    inserted: int = 0
    unrecognized: int = 0
    events: list[AuthEvent] = field(default_factory=list)


def _canonical_path(source: Path) -> str:
    # Keep the configured path stable if it is a symlink whose target rotates.
    return str(source.absolute())


def file_source_id(path: str | Path, device: int, inode: int) -> str:
    return f"file:{_canonical_path(Path(path))}:{device}:{inode}"


def poll_file(path: str | Path, store: Store, *, reference_year: int | None,
              checkpoint_id: str | None = None) -> FileBatch:
    """Read complete appended lines and atomically commit events with offset."""
    source = Path(path)
    canonical = _canonical_path(source)
    with source.open("rb") as handle:
        stat = os.fstat(handle.fileno())
        source_id = checkpoint_id or file_source_id(source, stat.st_dev, stat.st_ino)
        saved = store.checkpoint(source_id)
        # Adopt Phase 5's path-only checkpoint on first access without losing its
        # offset or pending bytes. Future checkpoints are keyed by filesystem inode.
        if saved is None and checkpoint_id is None:
            saved = store.checkpoint(f"file:{canonical}") or store.checkpoint(f"file:{source.resolve()}")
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
            handle.seek(max(0, offset - len(marker)))
            if handle.read(min(offset, len(marker))) != marker:
                offset, pending, marker = 0, b"", b""
                generation = uuid.uuid4().hex
        if not generation:
            generation = uuid.uuid4().hex
        handle.seek(offset)
        chunk = handle.read()
        end_offset = offset + len(chunk)
        marker_size = min(64, end_offset)
        handle.seek(end_offset - marker_size)
        new_marker = handle.read(marker_size)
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
        store.save_checkpoint(source_id, device=stat.st_dev, inode=stat.st_ino,
                              offset_bytes=end_offset, pending=tail, marker=new_marker,
                              generation=generation,
                              last_success=now, last_event=last_event, error=None, commit=False)
        store.conn.commit()
    except Exception:
        store.conn.rollback()
        raise
    return batch


def poll_file_source(path: str | Path, store: Store, *, reference_year: int | None) -> FileBatch:
    """Poll the active path and any renamed, uncompressed rotated inode tails."""
    source = Path(path)
    canonical = _canonical_path(source)
    result = poll_file(source, store, reference_year=reference_year)
    current_stat = source.stat()
    known_prefix = f"file:{canonical}:"
    candidates = [Path(f"{source}.{number}") for number in range(1, 11)]
    candidates.extend(source.parent.glob(source.name + ".*"))
    candidates.extend(source.parent.glob(source.name + "-*"))
    unique = {str(candidate): candidate for candidate in candidates if candidate != source}
    for checkpoint in store.file_checkpoints(known_prefix):
        if checkpoint["device"] is None or checkpoint["inode"] is None:
            continue
        if checkpoint["device"] == current_stat.st_dev and checkpoint["inode"] == current_stat.st_ino:
            continue
        rotated = None
        for candidate in unique.values():
            try:
                candidate_stat = candidate.stat()
            except OSError:
                continue
            if (candidate.is_file() and not candidate.name.endswith((".gz", ".xz", ".zst"))
                    and candidate_stat.st_dev == checkpoint["device"]
                    and candidate_stat.st_ino == checkpoint["inode"]):
                rotated = candidate
                break
        if rotated is None:
            continue
        drained = poll_file(rotated, store, reference_year=reference_year,
                            checkpoint_id=checkpoint["source_id"])
        result.parsed += drained.parsed
        result.inserted += drained.inserted
        result.unrecognized += drained.unrecognized
        result.events.extend(drained.events)
    return result
