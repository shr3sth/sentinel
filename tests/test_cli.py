import pytest
from sentinel.cli import main


@pytest.mark.parametrize("args, expected", [
    (["--help"], "ingest"),
    (["ingest", "--help"], "authentication records"),
    (["monitor", "--help"], "Ctrl+C"),
    (["export", "--help"], "alert IDs"),
    (["demo", "--help"], "create synthetic ssh records"),
])
def test_cli_help_describes_commands(args, expected, capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(args)
    assert exit_info.value.code == 0
    assert expected.lower() in capsys.readouterr().out.lower()


def test_demo_cli_runs_and_refuses_silent_overwrite(tmp_path, capsys):
    directory = tmp_path / "demo"
    main(["demo", "--directory", str(directory)])
    output = capsys.readouterr().out
    assert "SYNTHETIC DATA ONLY" in output
    with pytest.raises(SystemExit) as exit_info:
        main(["demo", "--directory", str(directory)])
    assert exit_info.value.code == 2
    assert "--reset" in capsys.readouterr().err


def test_missing_ingest_file_has_cli_error_not_traceback(tmp_path, capsys):
    config = tmp_path / "config.toml"
    config.write_text(f'database = "{tmp_path / "state.db"}"\nreference_year = 2026\n')
    with pytest.raises(SystemExit) as exit_info:
        main(["--config", str(config), "ingest", str(tmp_path / "missing.log")])
    assert exit_info.value.code == 2
    error = capsys.readouterr().err
    assert "could not read authentication log" in error
    assert "Traceback" not in error
    assert not (tmp_path / "state.db").exists()


def test_export_rejects_non_integer_alert_ids_without_traceback(tmp_path, capsys):
    config = tmp_path / "config.toml"
    config.write_text(f'database = "{tmp_path / "state.db"}"\nreference_year = 2026\n')
    with pytest.raises(SystemExit) as exit_info:
        main(["--config", str(config), "export", str(tmp_path / "report.json"), "--ids", "one"])
    assert exit_info.value.code == 2
    error = capsys.readouterr().err
    assert "could not export report" in error
    assert "Traceback" not in error
