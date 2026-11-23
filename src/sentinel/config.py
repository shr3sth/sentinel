"""Configuration loading and validation."""
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import tomllib


@dataclass(frozen=True)
class Config:
    database: Path = Path("sentinel.sqlite3")
    # RFC 3164 timestamps omit the year. Use the local current year unless the
    # operator supplies the year represented by an archived log.
    reference_year: int | None = datetime.now().year
    failed_login_threshold: int = 5
    brute_force_threshold: int = 10
    brute_force_window_seconds: int = 300
    success_after_failures_threshold: int = 5
    success_after_failures_window_seconds: int = 900
    auth_log_path: Path = Path("/var/log/secure")
    monitoring_source: str = "file"
    monitor_poll_seconds: int = 2
    multiple_user_threshold: int = 5
    multiple_ip_threshold: int = 3
    target_window_seconds: int = 600

    def validate(self) -> None:
        for key in ("failed_login_threshold", "brute_force_threshold", "brute_force_window_seconds",
                    "success_after_failures_threshold", "success_after_failures_window_seconds",
                    "monitor_poll_seconds", "multiple_user_threshold", "multiple_ip_threshold", "target_window_seconds"):
            if getattr(self, key) < 1:
                raise ValueError(f"{key} must be a positive integer")
        if self.reference_year is not None and not 1970 <= self.reference_year <= 9999:
            raise ValueError("reference_year must be between 1970 and 9999")
        if self.monitoring_source not in {"file", "journal"}:
            raise ValueError("monitoring_source must be file or journal")


def load_config(path: str | Path | None = None) -> Config:
    if path is None:
        cfg = Config()
    else:
        raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        detection = raw.get("detection", {})
        cfg = Config(database=Path(raw.get("database", "sentinel.sqlite3")),
                     reference_year=raw.get("reference_year", datetime.now().year),
                     failed_login_threshold=detection.get("failed_login_threshold", 5),
                     brute_force_threshold=detection.get("brute_force_threshold", 10),
                     brute_force_window_seconds=detection.get("brute_force_window_seconds", 300),
                     success_after_failures_threshold=detection.get("success_after_failures_threshold", 5),
                     success_after_failures_window_seconds=detection.get("success_after_failures_window_seconds", 900),
                     auth_log_path=Path(raw.get("auth_log_path", "/var/log/secure")),
                     monitoring_source=raw.get("monitoring_source", "file"),
                     monitor_poll_seconds=raw.get("monitor_poll_seconds", 2),
                     multiple_user_threshold=detection.get("multiple_user_threshold", 5),
                     multiple_ip_threshold=detection.get("multiple_ip_threshold", 3),
                     target_window_seconds=detection.get("target_window_seconds", 600))
    cfg.validate()
    return cfg
