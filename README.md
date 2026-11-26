# SENTINEL

![SENTINEL radar and signal logo](dashboard/assets/sentinel-logo.svg)

SENTINEL is a local Linux authentication monitoring and threat detection project. It collects supported SSH authentication records from a log file or the systemd journal, correlates events in SQLite, creates explainable alerts with linked evidence, and presents that evidence in a Streamlit dashboard.

SENTINEL is an analysis tool. It does not block connections, modify system authentication, or prove that a host is compromised.

## Features

- Incremental file ingestion with persistent offsets, partial-line buffering, truncation detection, and inode-aware rotation handling.
- Fedora-compatible `journalctl` JSON adapter with resumable cursors.
- Foreground monitoring with event and checkpoint persistence in SQLite.
- Timestamp-windowed repeated failure, brute-force, success-after-failures, password-spraying, and distributed-account signals.
- Stable alert identities, lifecycle status, and linked event evidence.
- Local Streamlit investigation dashboard and CSV/JSON exports.
- Synthetic, isolated end-to-end demo that never uses the configured production database.

## Architecture

```mermaid
flowchart LR
    F[Auth log file] --> IF[Incremental file adapter<br/>offset, rotation, partial lines]
    J[systemd journalctl JSON] --> JA[Journal adapter<br/>cursor and field validation]
    IF --> P[Parser and normalization]
    JA --> P
    P --> E[Normalized AuthEvent]
    E --> DB[(SQLite events and source checkpoints)]
    DB --> D[Timestamp-windowed detection rules]
    D --> A[(Alerts and linked evidence)]
    DB --> CLI[SENTINEL CLI]
    A --> CLI
    DB --> UI[Read-only Streamlit dashboard]
    A --> UI
    A --> R[CSV and JSON report exports]
```

### Technology

Python 3.11+, SQLite, systemd `journalctl`, Streamlit, pandas, setuptools, and pytest. Collection, detection, and persistence use the Python standard library; Streamlit and pandas are optional dashboard dependencies. The project has no threat-intelligence, geolocation, or external API dependency.

## Install on Fedora or Linux

Install Python 3.11+ and pip using your distribution's package manager if needed. Then create an isolated environment and install SENTINEL:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dashboard,test]'
cp config.example.toml config.toml
.venv/bin/sentinel --help
```

The `sentinel` executable is installed into `.venv/bin`. The `dashboard` extra installs Streamlit and pandas; the `test` extra installs pytest. To install only the CLI, use `.venv/bin/python -m pip install -e .`.

## Configuration

`config.example.toml` is safe to copy and edit. `config.toml` is local and ignored by Git. Relative database and file paths in a config are resolved relative to that config file, so the CLI and dashboard use the same database even when launched from different working directories. The dashboard loads the same file when given `SENTINEL_CONFIG=config.toml`.

| Setting | Default | Description |
| --- | --- | --- |
| `database` | `sentinel.sqlite3` | SQLite database path |
| `reference_year` | current year | Year for yearless syslog timestamps |
| `auth_log_path` | `/var/log/secure` | Default file source for monitoring |
| `monitoring_source` | `file` | Default monitor source: `file` or `journal` |
| `monitor_poll_seconds` | `2` | File polling interval |
| `detection.failed_login_threshold` | `5` | Same-user/IP failure threshold |
| `detection.brute_force_threshold` | `10` | Failures from one IP threshold |
| `detection.brute_force_window_seconds` | `300` | Repeated failure and brute-force window |
| `detection.success_after_failures_threshold` | `5` | Failures preceding a success signal |
| `detection.success_after_failures_window_seconds` | `900` | Success lookback interval |
| `detection.multiple_user_threshold` | `5` | Distinct usernames targeted from one IP |
| `detection.multiple_ip_threshold` | `3` | Distinct IPs targeting one username |
| `detection.target_window_seconds` | `600` | Multi-target signal window |

Thresholds and windows must be positive integers. `reference_year` must be an integer from 1970 to 9999 or `null`.

## CLI

`--config` appears before the command.

```bash
# Analyze new complete records from an authorized log file
.venv/bin/sentinel --config config.toml ingest /var/log/secure

# Debian or Ubuntu path
.venv/bin/sentinel --config config.toml ingest /var/log/auth.log

# Start the configured file monitor (Ctrl+C stops it)
.venv/bin/sentinel --config config.toml monitor

# Export alert IDs and linked evidence
.venv/bin/sentinel --config config.toml export incident.json --ids 1,2 --format json
.venv/bin/sentinel --config config.toml export incident.csv --ids 1,2 --format csv
```

Repeated file ingestion reads only new complete lines. Existing phase database records are preserved and matching old events are adopted on first checkpoint migration.

## Synthetic end-to-end demonstration

The demo uses fixed timestamps, synthetic usernames, and documentation-only IP addresses. It writes a separate `.sentinel-demo/` directory by default, creates a separate SQLite database, links evidence, and writes JSON and CSV reports. It does not read system logs or use the database in `config.toml`.

```bash
.venv/bin/sentinel demo
```

The command refuses to overwrite a marked demo directory. To rebuild it, use:

```bash
.venv/bin/sentinel demo --reset
```

Reset removes only the demo's known database/report/config/log artifacts and retains unrelated files in that directory. The demo directory must have SENTINEL's marker; an unmarked nonempty directory is never reset.

The command prints a dashboard command using the demo configuration. Run that command from the repository root to inspect the synthetic events and evidence.

## Fedora systemd journal monitoring

Start a read-only journal stream:

```bash
.venv/bin/sentinel --config config.toml monitor --source journal
```

SENTINEL runs `journalctl --output=json --no-pager --follow --lines=0` and uses argument lists, never a shell. It persists journal cursors with events. If journal vacuuming or another journal change makes a saved cursor unavailable, SENTINEL reports that condition, clears the cursor, and resumes from the current tail. Records between the expired cursor and the new tail may no longer be available.

Root is not inherently required. Access depends on the host's journal ACLs and group configuration; file access depends on the log's owner and mode. SENTINEL does not elevate privileges or start a privileged service. If journal access fails, the monitor reports the error and retries.

## Dashboard

Monitoring and presentation are separate processes. Start collection in one terminal, then launch the dashboard against the same config/database:

```bash
SENTINEL_CONFIG=config.toml .venv/bin/streamlit run dashboard/app.py --server.address 127.0.0.1
```

The dashboard shows stored event and alert evidence, source health, the last recorded monitor state, last successful collection, and source errors. Refresh the page to load new database content. The dashboard does not collect logs.

The source checkout command above uses `dashboard/app.py`. A wheel installation also installs the dashboard entry file and SVG assets under `.venv/share/sentinel/dashboard/`, so an installed copy can be launched with `SENTINEL_CONFIG=config.toml .venv/bin/streamlit run .venv/share/sentinel/dashboard/app.py --server.address 127.0.0.1`.

### Screenshots

Screenshots are not included yet. Portfolio placeholders: add the Overview page at `docs/screenshots/overview.png`, the alert evidence view at `docs/screenshots/alert-evidence.png`, and the report page at `docs/screenshots/reports.png` after capturing the synthetic demo.

## Detection behaviour

- **Repeated failed logins:** configured failure count for the same username and source IP inside the brute-force window.
- **Brute-force burst:** configured failure count from one source IP inside the burst window, across usernames.
- **Successful login after suspicious failures:** success for the same username and IP after the configured number of failures in its lookback interval.
- **Multiple usernames from one IP:** the configured number of distinct accounts receives failures from the same IP inside the target window. This can indicate password spraying; it does not prove intent.
- **One username from multiple IPs:** failures against one account come from the configured number of distinct IPs inside the target window. Shared infrastructure can also explain this signal.

Alerts include a rule explanation, thresholds/windows, and linked evidence. Reprocessing updates relevant alerts without reopening resolved alerts. These heuristics can produce false positives due to NAT, shared accounts, clock skew, incomplete logs, or parser coverage.

See the [detection rule reference](docs/detection-rules.md) for triggers, severity scaling, evidence, and limitations. Follow the [synthetic demo walkthrough](docs/demo-walkthrough.md) to inspect a repeatable end-to-end run.

## Testing

Run the complete deterministic suite:

```bash
.venv/bin/pytest -q
```

Tests use temporary databases and synthetic records. Journal tests mock subprocess output and never query the host journal. Packaging can be checked in a separate virtual environment using `python -m pip install .` followed by `sentinel --help`.

## Limitations

- The syslog parser recognizes a limited set of OpenSSH `Failed password`, `Invalid user`, and `Accepted ... for ...` lines. Journal parsing filters SSH services and supports those message forms; other PAM/SSH messages are not inferred.
- Yearless RFC 3164 timestamps need `reference_year` and are interpreted as UTC. No local timezone or year-rollover inference is performed. Journal timestamps retain UTC precision.
- File rotation handling follows device/inode identity and drains renamed, uncompressed rotated files matching common `path.1` or `path-date` patterns. A rotated file deleted or compressed before SENTINEL drains it may have an unread tail that cannot be recovered.
- If an expired journal cursor points to vacuumed history, SENTINEL resumes at the current tail and reports a possible gap.
- SQLite uses a 10-second busy timeout for multiple readers/writers. It is a local single-node database, not a distributed event store.
- Dashboard state is the last persisted monitor state, not a process supervisor or liveness guarantee.

## Security and privacy

Only monitor or ingest logs you are authorized to review. Authentication messages and journal metadata may contain sensitive information; protect the SQLite database and exported reports. Newly created databases and reports use owner-only file permissions, and the synthetic demo directory is owner-only. Existing database permissions are not changed. The dashboard has no authentication layer, so bind it to localhost or place it behind an appropriately secured access layer. The dashboard escapes database-controlled text placed in HTML, report creation refuses symlink destinations, and CSV exports neutralize spreadsheet formula prefixes. JSON exports preserve raw evidence. Database encryption, retention management, host hardening, and alert response are outside SENTINEL's scope.

No software can be described as completely secure. SENTINEL's security boundary is local, read-only collection plus analysis; it does not change host authentication policy or send telemetry to an external service.

## Future possibilities (not implemented)

Potential future work includes richer PAM formats, explicit retention controls, authenticated remote dashboard access, and packaging a systemd service. These are not part of the current implementation.
