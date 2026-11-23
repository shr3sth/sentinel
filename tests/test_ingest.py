from pathlib import Path
from datetime import datetime
import pytest
from sentinel.config import Config
from sentinel.ingest import ingest_file
from sentinel.storage import Store


def _line(second, user="alice", ip="192.0.2.1", auth="Failed password"):
    return f"Jan 01 00:00:{second:02d} host sshd[1]: {auth} for {user} from {ip} port 22\n"


def _cfg(tmp_path, **kw):
    values = dict(database=tmp_path / "test.db", reference_year=2026,
                  failed_login_threshold=5, brute_force_threshold=20,
                  brute_force_window_seconds=300, success_after_failures_threshold=5,
                  success_after_failures_window_seconds=900)
    values.update(kw)
    return Config(**values)


def test_ingestion_deduplicates_and_links_evidence(tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "auth.log"
    cfg = Config(database=tmp_path / "test.db", reference_year=2026, failed_login_threshold=5,
                 brute_force_threshold=10, brute_force_window_seconds=300,
                 success_after_failures_threshold=5, success_after_failures_window_seconds=900)
    first = ingest_file(fixture, cfg)
    second = ingest_file(fixture, cfg)
    assert first["parsed"] == 16 and first["inserted"] == 16 and first["alerts"] == 4
    assert second["inserted"] == 0 and second["alerts"] == 0
    with Store(cfg.database) as store:
        assert len(store.query_events()) == 16
        alerts = store.query_alerts()
        assert len(alerts) == 4
        assert alerts
        assert store.evidence(alerts[0]["id"])


def test_default_reference_year_ingests_supported_fixture(tmp_path, monkeypatch):
    fixture = Path(__file__).parent / "fixtures" / "auth.log"
    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 1, tzinfo=tz)
    monkeypatch.setattr("sentinel.config.datetime", FixedDateTime)
    cfg = Config(database=tmp_path / "default-year.db")
    result = ingest_file(fixture, cfg)
    assert cfg.reference_year == 2026
    assert result == {"parsed": 16, "inserted": 16, "unrecognized": 0, "alerts": 4}
    with Store(cfg.database) as store:
        assert len(store.query_events()) == 16
        assert len(store.query_alerts()) == 4


def test_malformed_unsupported_timestamp_and_empty_input(tmp_path):
    cfg = Config(database=tmp_path / "test.db", reference_year=2026)
    bad = tmp_path / "bad.log"
    bad.write_text("not a syslog line\nNov 22 25:61:99 host sshd: Failed password for a from 192.0.2.1 port 22\nNov 22 10:00:00 host kernel: unrelated message\n")
    result = ingest_file(bad, cfg)
    assert result == {"parsed": 0, "inserted": 0, "unrecognized": 3, "alerts": 0}
    empty = tmp_path / "empty.log"
    empty.write_text("")
    assert ingest_file(empty, cfg) == {"parsed": 0, "inserted": 0, "unrecognized": 0, "alerts": 0}
    with Store(cfg.database) as store:
        assert store.query_events() == []
        assert store.query_alerts() == []


def test_cross_batch_correlation_window_and_scoping(tmp_path):
    cfg = _cfg(tmp_path)
    one, two, three = (tmp_path / f"{n}.log" for n in range(3))
    one.write_text("".join(_line(i) for i in range(3)))
    two.write_text("".join(_line(i) for i in range(3, 7)))
    three.write_text("".join(_line(i) for i in range(7, 12)))
    assert ingest_file(one, cfg)["alerts"] == 0
    assert ingest_file(two, cfg)["alerts"] == 1
    assert ingest_file(three, cfg)["alerts"] == 0
    with Store(cfg.database) as store:
        alerts = store.query_alerts()
        repeated = [a for a in alerts if a["rule_id"] == "repeated_failures"]
        assert len(repeated) == 1
        assert len(store.evidence(repeated[0]["id"])) == 12


def test_outside_window_and_distinct_ips_users_do_not_combine(tmp_path):
    cfg = _cfg(tmp_path, failed_login_threshold=4, brute_force_window_seconds=10)
    path = tmp_path / "split.log"
    path.write_text(_line(0) + _line(1) + _line(2) + _line(3, user="bob") +
                    _line(4, ip="192.0.2.2") + _line(5, ip="192.0.2.2") +
                    _line(40) + _line(41) + _line(42))
    ingest_file(path, cfg)
    with Store(cfg.database) as store:
        assert store.query_alerts() == []


def test_success_after_failures_across_batches_and_status_preserved(tmp_path):
    cfg = _cfg(tmp_path)
    first, second = tmp_path / "failures.log", tmp_path / "success.log"
    first.write_text("".join(_line(i) for i in range(3)))
    second.write_text("".join(_line(i + 3) for i in range(2)) + _line(6, auth="Accepted password"))
    ingest_file(first, cfg)
    assert ingest_file(second, cfg)["alerts"] >= 1
    with Store(cfg.database) as store:
        alert = next(a for a in store.query_alerts() if a["rule_id"] == "success_after_failures")
        store.set_status(alert["id"], "resolved")
    later = tmp_path / "later.log"
    later.write_text(_line(7, auth="Accepted password"))
    assert ingest_file(later, cfg)["alerts"] == 0
    with Store(cfg.database) as store:
        alert = next(a for a in store.query_alerts() if a["rule_id"] == "success_after_failures")
        assert alert["status"] == "resolved"
        assert len(store.evidence(alert["id"])) >= 6


def test_identical_lines_are_distinct_but_exact_reingestion_is_idempotent(tmp_path):
    cfg = _cfg(tmp_path)
    source = tmp_path / "repeat.log"
    line = _line(1)
    source.write_text(line + line + _line(2))
    first = ingest_file(source, cfg)
    second = ingest_file(source, cfg)
    assert first["inserted"] == 3
    assert second["inserted"] == 0
    with Store(cfg.database) as store:
        assert len(store.query_events()) == 3


def test_incremental_append_restart_incomplete_line_rotation_and_truncation(tmp_path):
    from sentinel.incremental import poll_file, poll_file_source
    cfg = _cfg(tmp_path)
    source = tmp_path / "secure.log"
    source.write_text(_line(1).rstrip("\n"))
    with Store(cfg.database) as store:
        assert poll_file(source, store, reference_year=2026).inserted == 0
    with source.open("a") as handle:
        handle.write("\n" + _line(2))
    with Store(cfg.database) as store:  # simulates process restart
        batch = poll_file(source, store, reference_year=2026)
        assert batch.inserted == 2
    with Store(cfg.database) as store:
        assert poll_file(source, store, reference_year=2026).inserted == 0
    source.write_text(_line(3))  # copytruncate, same path and commonly same inode
    with Store(cfg.database) as store:
        assert poll_file(source, store, reference_year=2026).inserted == 1
    with source.open("a") as handle:
        handle.write(_line(5))  # this old-inode record arrives after the last poll
    rotated = Path(str(source) + ".1")
    source.replace(rotated)
    replacement = tmp_path / "replacement"
    replacement.write_text(_line(4))
    replacement.replace(source)  # new active path after rename rotation
    with Store(cfg.database) as store:
        batch = poll_file_source(source, store, reference_year=2026)
        assert batch.inserted == 2
        assert len(store.query_events()) == 5


def test_appended_line_after_incomplete_tail_is_processed_once(tmp_path):
    from sentinel.incremental import poll_file
    cfg = _cfg(tmp_path)
    source = tmp_path / "secure.log"
    source.write_text(_line(1).rstrip("\n"))
    with Store(cfg.database) as store:
        assert poll_file(source, store, reference_year=2026).inserted == 0
    with source.open("a") as handle:
        handle.write("\n")
    with Store(cfg.database) as store:
        assert poll_file(source, store, reference_year=2026).inserted == 1
        assert poll_file(source, store, reference_year=2026).inserted == 0


def test_checkpoint_failure_rolls_back_event_commit_and_replays_safely(tmp_path, monkeypatch):
    from sentinel.incremental import poll_file
    cfg = _cfg(tmp_path)
    source = tmp_path / "secure.log"
    source.write_text(_line(1))
    original = Store.save_checkpoint
    def fail_once(*args, **kwargs):
        raise OSError("simulated interruption before checkpoint commit")
    monkeypatch.setattr(Store, "save_checkpoint", fail_once)
    with Store(cfg.database) as store:
        with pytest.raises(OSError):
            poll_file(source, store, reference_year=2026)
        assert store.query_events() == []
    monkeypatch.setattr(Store, "save_checkpoint", original)
    with Store(cfg.database) as store:
        assert poll_file(source, store, reference_year=2026).inserted == 1
        assert len(store.query_events()) == 1


def test_first_incremental_read_adopts_matching_legacy_event(tmp_path):
    cfg = _cfg(tmp_path)
    source = tmp_path / "legacy.log"
    line = _line(1).rstrip("\n")
    source.write_text(line + "\n")
    from sentinel.parser import parse_line
    legacy = parse_line(line, reference_year=2026, source_file=source.name)
    with Store(cfg.database) as store:
        store.add_event(legacy)
    result = ingest_file(source, cfg)
    assert result["inserted"] == 0
    with Store(cfg.database) as store:
        assert len(store.query_events()) == 1
