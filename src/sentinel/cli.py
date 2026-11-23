"""Command line interface for SENTINEL ingestion, monitoring, demos, and reports."""
import argparse
from pathlib import Path
import sqlite3
import tomllib
from .config import load_config
from .demo import run_demo
from .ingest import ingest_file
from .monitor import monitor
from .reporting import export_report
from .storage import Store


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="sentinel", description="Local Linux authentication monitoring and explainable detections.",
        epilog="Examples: sentinel --config config.toml ingest /var/log/secure; sentinel --config config.toml monitor --source journal")
    parser.add_argument("--config", help="TOML configuration file (default settings are used when omitted)")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    ingest = sub.add_parser("ingest", help="analyze new records from an authentication log", description="Incrementally ingest complete SSH authentication records from a log file.")
    ingest.add_argument("logfile", help="path to an authorized auth.log or secure log")
    watch = sub.add_parser("monitor", help="continuously monitor a file or systemd journal", description="Run foreground monitoring; press Ctrl+C to stop cleanly.")
    watch.add_argument("--source", choices=("file", "journal"), help="source type (default: configured monitoring_source)")
    watch.add_argument("--path", help="authentication log path (file source only; default: configured auth_log_path)")
    report = sub.add_parser("export", help="export selected alert records and evidence", description="Write selected alerts and linked evidence to JSON or CSV.")
    report.add_argument("destination", help="output report path")
    report.add_argument("--ids", required=True, help="comma-separated alert IDs, for example 1,2")
    report.add_argument("--format", choices=("json", "csv"), default="json", help="report format (default: json)")
    demo = sub.add_parser("demo", help="run an isolated synthetic end-to-end demonstration", description="Create synthetic SSH records, alerts, linked evidence, and reports in a separate marked directory. Existing demo artifacts are never overwritten without --reset.")
    demo.add_argument("--directory", help="demo data directory (default: .sentinel-demo in the current directory)")
    demo.add_argument("--reset", action="store_true", help="rebuild only known artifacts inside a valid SENTINEL demo directory")
    args = parser.parse_args(argv)

    if args.command == "demo":
        try:
            run_demo(args.directory, reset=args.reset)
        except (OSError, ValueError, sqlite3.Error) as exc:
            parser.error(str(exc))
        return

    try:
        config = load_config(args.config)
    except (OSError, ValueError, TypeError, tomllib.TOMLDecodeError) as exc:
        parser.error(f"could not load configuration: {exc}")

    if args.command == "ingest":
        try:
            print(ingest_file(args.logfile, config))
        except (OSError, sqlite3.Error) as exc:
            parser.error(f"could not read authentication log: {exc}")
    elif args.command == "monitor":
        try:
            monitor(config, source=args.source, path=args.path)
        except KeyboardInterrupt:
            source = args.source or config.monitoring_source
            source_id = "journal:system" if source == "journal" else f"file:{Path(args.path or config.auth_log_path).resolve()}"
            with Store(config.database) as store:
                store.set_monitoring_state(source_id, "stopped")
            print("Monitoring stopped")
        except (OSError, ValueError, sqlite3.Error) as exc:
            parser.error(f"monitor stopped: {exc}")
    else:
        try:
            alert_ids = [int(value.strip()) for value in args.ids.split(",") if value.strip()]
            if not alert_ids:
                raise ValueError("provide at least one alert ID")
            destination = Path(args.destination)
            database = Path(config.database)
            if destination.exists() and database.exists() and destination.samefile(database):
                raise ValueError("report destination must not be the configured SQLite database")
            with Store(config.database) as store:
                export_report(store, alert_ids, destination, args.format)
            print(f"Exported report to {destination}")
        except (ValueError, OSError, sqlite3.Error) as exc:
            parser.error(f"could not export report: {exc}")


if __name__ == "__main__": main()
