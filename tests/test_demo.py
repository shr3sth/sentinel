import json
import pytest
from sentinel.demo import run_demo
from sentinel.storage import Store


def test_demo_generates_isolated_synthetic_events_alerts_evidence_and_exports(tmp_path):
    normal_database = tmp_path / "normal.sqlite3"
    with Store(normal_database):
        pass
    demo_dir = tmp_path / "showcase"
    messages = []
    result = run_demo(demo_dir, output=messages.append)
    assert result["events"] == 7
    assert result["alerts"] == 3
    assert result["evidence"] >= 19
    assert set(result["rules"]) == {"repeated_failures", "brute_force_burst", "success_after_failures"}
    assert "SYNTHETIC DATA ONLY" in messages[0]
    assert normal_database.exists()
    assert json.loads((demo_dir / "report.json").read_text())
    assert (demo_dir / "report.csv").read_text().startswith("alert_id,")
    with Store(result["database"]) as store:
        assert len(store.query_events()) == 7
        assert all(store.evidence(row["id"]) for row in store.query_alerts())


def test_demo_refuses_existing_data_and_reset_only_removes_known_artifacts(tmp_path):
    demo_dir = tmp_path / "showcase"
    first = run_demo(demo_dir, output=lambda _: None)
    original_report = (demo_dir / "report.json").read_bytes()
    with pytest.raises(FileExistsError):
        run_demo(demo_dir, output=lambda _: None)
    assert (demo_dir / "report.json").read_bytes() == original_report
    unrelated = demo_dir / "keep.txt"
    unrelated.write_text("leave this user data")
    second = run_demo(demo_dir, reset=True, output=lambda _: None)
    assert unrelated.read_text() == "leave this user data"
    assert second["events"] == 7
    assert (demo_dir / "report.json").read_bytes() == original_report
    assert first["database"].exists()


def test_demo_refuses_unmarked_nonempty_directory(tmp_path):
    directory = tmp_path / "existing"
    directory.mkdir()
    (directory / "data.txt").write_text("user data")
    with pytest.raises(FileExistsError):
        run_demo(directory, reset=True, output=lambda _: None)
