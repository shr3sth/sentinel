import pytest
from sentinel.config import Config, load_config


@pytest.mark.parametrize("field,value", [
    ("failed_login_threshold", 0),
    ("monitor_poll_seconds", True),
    ("multiple_ip_threshold", "3"),
    ("reference_year", "2026"),
    ("monitoring_source", "syslog"),
])
def test_invalid_config_values_fail_with_clear_value_error(tmp_path, field, value):
    config = Config()
    with pytest.raises(ValueError):
        Config(**{**config.__dict__, field: value}).validate()


def test_detection_section_must_be_a_toml_table(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('database="local.db"\n[detection]\nfailed_login_threshold="five"\n')
    with pytest.raises(ValueError, match="failed_login_threshold"):
        load_config(path)
    path.write_text('database="local.db"\ndetection="invalid"\n')
    with pytest.raises(ValueError, match="TOML table"):
        load_config(path)


def test_relative_config_paths_resolve_against_config_file(tmp_path):
    path = tmp_path / "settings" / "config.toml"
    path.parent.mkdir()
    path.write_text('database="state/sentinel.db"\nauth_log_path="logs/secure"\nreference_year=2026\n')
    config = load_config(path)
    assert config.database == path.parent / "state/sentinel.db"
    assert config.auth_log_path == path.parent / "logs/secure"


def test_database_config_requires_nonempty_string(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("database=42\n")
    with pytest.raises(ValueError, match="database must be a non-empty path string"):
        load_config(path)
