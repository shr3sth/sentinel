"""Parse common Debian/Ubuntu and Red Hat syslog authentication lines."""
from datetime import datetime, timezone
import re
from .models import AuthEvent

SYSLOG = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\w:.%-]+) port (?P<port>\d+)")
ACCEPTED = re.compile(r"Accepted (?:\S+ )?for (?P<user>\S+) from (?P<ip>[\w:.%-]+) port (?P<port>\d+)")
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\w:.%-]+)")


def parse_line(line: str, *, reference_year: int | None = None, source_file: str | None = None) -> AuthEvent | None:
    """Return an event for recognized SSH authentication records, else None.

    Yearless syslog timestamps require an explicit reference_year to avoid guessing.
    """
    text = line.rstrip("\r\n")
    match = SYSLOG.match(text)
    if not match or reference_year is None:
        return None
    try:
        stamp = datetime.strptime(f"{reference_year} {match['ts']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    msg = match["msg"]
    failed = FAILED.search(msg)
    accepted = ACCEPTED.search(msg)
    invalid = INVALID.search(msg)
    auth = failed or accepted or invalid
    if not auth:
        return None
    kind = "failure" if failed or invalid else "success"
    return AuthEvent(timestamp=stamp, event_type=kind, raw_line=text,
                     username=auth.group("user"), source_ip=auth.group("ip"),
                     source_port=int(auth.groupdict().get("port") or 0) or None,
                     host=match["host"], service=match["proc"].strip(), message=msg,
                     source_file=source_file, timestamp_raw=match["ts"])
