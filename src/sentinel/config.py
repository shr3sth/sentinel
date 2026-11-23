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
        if not isinstance(self.database, (str, Path)) or not str(self.database).strip():
            raise ValueError("database must be a non-empty path")
        for key in ("failed_login_threshold", "brute_force_threshold", "brute_force_window_seconds",
                    "success_after_failures_threshold", "success_after_failures_window_seconds",
                    "monitor_poll_seconds", "multiple_user_threshold", "multiple_ip_threshold", "target_window_seconds"):
            value = getattr(self, key)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{key} must be a positive integer")
        if self.reference_year is not None and (not isinstance(self.reference_year, int) or isinstance(self.reference_year, bool) or not 1970 <= self.reference_year <= 9999):
            raise ValueError("reference_year must be an integer between 1970 and 9999, or null")
        if not isinstance(self.monitoring_source, str) or self.monitoring_source not in {"file", "journal"}:
            raise ValueError("monitoring_source must be file or journal")


def load_config(path: str | Path | None = None) -> Config:
    if path is None:
        cfg = Config()
    else:
        config_path = Path(path).expanduser().resolve()
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
        database_value = raw.get("database", "sentinel.sqlite3")
        if not isinstance(database_value, str) or not database_value.strip():
            raise ValueError("database must be a non-empty path string")
        detection = raw.get("detection", {})
        if not isinstance(detection, dict):
            raise ValueError("[detection] must be a TOML table")
        database = Path(database_value).expanduser()
        auth_log_path = Path(raw.get("auth_log_path", "/var/log/secure")).expanduser()
        if not database.is_absolute():
            database = config_path.parent / database
        if not auth_log_path.is_absolute():
            auth_log_path = config_path.parent / auth_log_path
        cfg = Config(database=database,
                     reference_year=raw.get("reference_year", datetime.now().year),
                     failed_login_threshold=detection.get("failed_login_threshold", 5),
                     brute_force_threshold=detection.get("brute_force_threshold", 10),
                     brute_force_window_seconds=detection.get("brute_force_window_seconds", 300),
                     success_after_failures_threshold=detection.get("success_after_failures_threshold", 5),
                     success_after_failures_window_seconds=detection.get("success_after_failures_window_seconds", 900),
                     auth_log_path=auth_log_path,
                     monitoring_source=raw.get("monitoring_source", "file"),
                     monitor_poll_seconds=raw.get("monitor_poll_seconds", 2),
                     multiple_user_threshold=detection.get("multiple_user_threshold", 5),
                     multiple_ip_threshold=detection.get("multiple_ip_threshold", 3),
                     target_window_seconds=detection.get("target_window_seconds", 600))
    cfg.validate()
    return cfg
