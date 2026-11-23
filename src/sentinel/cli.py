"""Command line interface for offline log ingestion and incident export."""
import argparse
from .config import load_config
from .ingest import ingest_file
from .monitor import monitor
from .reporting import export_report
from .storage import Store


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel", description="Offline Linux authentication log analysis")
    parser.add_argument("--config", help="TOML configuration file")
    sub = parser.add_subparsers(dest="command", required=True)
    ingest = sub.add_parser("ingest", help="analyze a supplied authentication log")
    ingest.add_argument("logfile")
    watch = sub.add_parser("monitor", help="continuously monitor an auth log or systemd journal")
    watch.add_argument("--source", choices=("file", "journal"), help="source type; defaults to configuration")
    watch.add_argument("--path", help="authentication log path for file monitoring")
    report = sub.add_parser("export", help="export alerts and evidence")
    report.add_argument("destination")
    report.add_argument("--ids", required=True, help="comma-separated alert IDs")
    report.add_argument("--format", choices=("json","csv"), default="json")
    args = parser.parse_args()
    config = load_config(args.config)
    if args.command == "ingest":
        print(ingest_file(args.logfile, config))
    elif args.command == "monitor":
        try:
            monitor(config, source=args.source, path=args.path)
        except KeyboardInterrupt:
            from pathlib import Path
            with Store(config.database) as store:
                source_id = "journal:system" if (args.source or config.monitoring_source) == "journal" else f"file:{Path(args.path or config.auth_log_path).resolve()}"
                store.set_monitoring_state(source_id, "stopped")
            print("Monitoring stopped")
    else:
        with Store(config.database) as store:
            export_report(store,[int(value) for value in args.ids.split(",")],args.destination,args.format)
        print(f"Exported report to {args.destination}")


if __name__ == "__main__": main()
