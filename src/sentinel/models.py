"""Shared data models for normalized authentication events and alerts."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    event_type: str
    raw_line: str
    username: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    host: str | None = None
    service: str | None = None
    message: str = ""
    source_file: str | None = None
    timestamp_raw: str | None = None
    identity_key: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    window_start: datetime
    window_end: datetime
    summary: str
    evidence: list[AuthEvent] = field(default_factory=list)
    username: str | None = None
    source_ip: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
