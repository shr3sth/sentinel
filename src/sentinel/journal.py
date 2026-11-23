"""Read-only systemd journal adapter for SSH authentication records."""
import json
from datetime import datetime, timezone
from typing import Any, Iterator
from .models import AuthEvent
from .parser import ACCEPTED, FAILED, INVALID


class JournalCursorExpired(RuntimeError):
    """The journal no longer recognizes the persisted resume cursor."""


def parse_journal_record(value: str | dict[str, Any]) -> AuthEvent | None:
    """Normalize one journalctl JSON object; return None for invalid/unrelated rows."""
    try:
        entry = json.loads(value) if isinstance(value, str) else value
        if not isinstance(entry, dict):
            return None
        message = entry.get("MESSAGE")
        if isinstance(message, list):
            message = "".join(chr(part) for part in message if isinstance(part, int) and 0 <= part <= 255)
        if not isinstance(message, str):
            return None
        unit = str(entry.get("_SYSTEMD_UNIT", ""))
        service = str(entry.get("SYSLOG_IDENTIFIER", ""))
        unit_name = unit.lower().split(".", 1)[0]
        service_name = service.lower().split("[", 1)[0]
        is_sshd = unit_name == "sshd" or unit_name.startswith("sshd@") or service_name == "sshd"
        if not is_sshd:
            return None
        match = FAILED.search(message) or ACCEPTED.search(message) or INVALID.search(message)
        if not match:
            return None
        raw_timestamp = entry.get("__REALTIME_TIMESTAMP")
        micros = int(raw_timestamp)
        stamp = datetime.fromtimestamp(micros // 1_000_000, timezone.utc).replace(microsecond=micros % 1_000_000)
        failed = bool(FAILED.search(message) or INVALID.search(message))
        host = entry.get("_HOSTNAME")
        cursor = entry.get("__CURSOR")
        metadata = {k: entry[k] for k in ("__CURSOR", "__MONOTONIC_TIMESTAMP", "_BOOT_ID", "_UID", "_GID", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER", "PRIORITY") if k in entry}
        identity = f"journal:{cursor}" if cursor else None
        return AuthEvent(stamp, "failure" if failed else "success", message,
                         match.groupdict().get("user"), match.groupdict().get("ip"),
                         int(match.groupdict().get("port") or 0) or None, host,
                         service or unit or "sshd", message, f"journal:{host or 'unknown'}",
                         str(raw_timestamp), identity, metadata)
    except (ValueError, TypeError, KeyError, OverflowError, json.JSONDecodeError):
        return None


def journalctl_command(cursor: str | None = None) -> list[str]:
    args = ["journalctl", "--output=json", "--no-pager", "--follow", "--lines=0"]
    if cursor:
        args.append(f"--after-cursor={cursor}")
    return args


def iter_journal_records(*, cursor: str | None = None, popen=None, stop_event=None) -> Iterator[tuple[AuthEvent, str | None]]:
    """Yield normalized records from journalctl; injectable Popen keeps tests offline."""
    import subprocess
    launcher = popen or subprocess.Popen
    process = launcher(journalctl_command(cursor), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, bufsize=1)
    if process.stdout is None:
        raise RuntimeError("journalctl did not provide a JSON output stream")
    try:
        if stop_event is not None:
            try:
                import os
                import selectors
                fd = process.stdout.fileno()
            except (AttributeError, OSError, ValueError):
                fd = None
            if fd is not None:
                buffer = b""
                with selectors.DefaultSelector() as selector:
                    selector.register(fd, selectors.EVENT_READ)
                    while not stop_event.is_set():
                        if not selector.select(0.25):
                            if process.poll() is not None:
                                break
                            continue
                        chunk = os.read(fd, 4096)
                        if not chunk:
                            break
                        buffer += chunk
                        while b"\n" in buffer:
                            line, buffer = buffer.split(b"\n", 1)
                            event = parse_journal_record(line.decode("utf-8", errors="replace"))
                            if event:
                                yield event, event.metadata.get("__CURSOR")
                if stop_event.is_set():
                    return
                if buffer:
                    event = parse_journal_record(buffer.decode("utf-8", errors="replace"))
                    if event:
                        yield event, event.metadata.get("__CURSOR")
            else:
                for line in process.stdout:
                    if stop_event.is_set():
                        return
                    event = parse_journal_record(line)
                    if event:
                        yield event, event.metadata.get("__CURSOR")
        else:
            for line in process.stdout:
                event = parse_journal_record(line)
                if event:
                    yield event, event.metadata.get("__CURSOR")
        code = process.wait()
        if code:
            error = process.stderr.read() if process.stderr else ""
            lowered = error.lower()
            if cursor and "cursor" in lowered and any(term in lowered for term in ("invalid", "not found", "failed to seek", "expired")):
                raise JournalCursorExpired(error.strip() or "saved journal cursor is unavailable")
            raise RuntimeError(f"journalctl exited with status {code}: {error.strip()}")
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
