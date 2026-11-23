# SENTINEL

![SENTINEL radar and signal logo](dashboard/assets/sentinel-logo.svg)

SENTINEL is a local Linux authentication monitor. It parses supported SSH authentication events from syslog files or systemd journal JSON, stores events and alerts in SQLite, correlates detections across collection runs, and provides a read-only Streamlit review dashboard. It does not block traffic or establish that a host is compromised.

## Architecture

- `parser.py` normalizes RFC 3164 SSH authentication lines.
- `incremental.py` reads complete file records from a durable byte checkpoint.
- `journal.py` adapts `journalctl --output=json` records to the shared event model.
- `storage.py` persists events, alert evidence, file checkpoints, journal cursors, and source health in SQLite.
- `detectors/rules.py` evaluates timestamped event history and stores explainable alerts.
- `monitor.py` polls a file or consumes the journal stream. The dashboard only reads the shared database; it does not collect logs.
- `cli.py` exposes batch ingestion, monitoring, and CSV/JSON export.

## Install

Python 3.11 or newer is required.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test,dashboard]'
cp config.example.toml config.toml
```

SENTINEL uses only the Python standard library for ingestion, storage, detection, and monitoring. Streamlit and pandas are used by the dashboard; pytest is used for tests.

## Batch ingestion

The existing command remains available:

```bash
.venv/bin/sentinel --config config.toml ingest /var/log/secure
```

On Debian or Ubuntu, pass `/var/log/auth.log` instead. File ingestion is incremental per path and database: repeating the command with no file changes inserts no additional events. Its result counts records processed on this invocation.

## Fedora journal ingestion and monitoring

Journal mode is read-only and invokes `journalctl` with an argument list and JSON output. No shell is used. To start monitoring new journal entries:

```bash
.venv/bin/sentinel --config config.toml monitor --source journal
```

The monitor starts at the current journal tail and saves each journal cursor with its event. After interruption it resumes after the stored cursor. Stop with Ctrl+C.

To monitor a Fedora authentication file instead:

```bash
.venv/bin/sentinel --config config.toml monitor --source file --path /var/log/secure
```

The file source defaults to `/var/log/secure`; use `--path /var/log/auth.log` on Debian or Ubuntu. Monitoring is a foreground process. SENTINEL does not install or start a privileged system service.

### Permissions

Root is not inherently required. `journalctl` can read entries available to the current account. Access to system-wide records depends on the host's journal ACLs and group configuration; some distributions grant access through groups such as `systemd-journal` or `adm`. File access depends on the selected log's owner and mode. If access is denied, SENTINEL reports the source error; grant the account only the access appropriate for your environment rather than assuming the monitor should elevate itself.

## Configuration

`config.example.toml` documents the defaults. `--config` must appear before the subcommand.

| Setting | Default | Purpose |
| --- | --- | --- |
| `database` | `sentinel.sqlite3` | Shared SQLite database |
| `reference_year` | current year | Year for yearless syslog timestamps |
| `auth_log_path` | `/var/log/secure` | Default file monitor path |
| `monitoring_source` | `file` | Default monitor source (`file` or `journal`) |
| `monitor_poll_seconds` | `2` | File polling interval |
| `detection.failed_login_threshold` | `5` | Failures for a username/IP pair |
| `detection.brute_force_threshold` | `10` | Failures from one IP |
| `detection.brute_force_window_seconds` | `300` | Window for repeated failures and bursts |
| `detection.success_after_failures_threshold` | `5` | Prior failures before a success signal |
| `detection.success_after_failures_window_seconds` | `900` | Lookback for success-after-failures |
| `detection.multiple_user_threshold` | `5` | Distinct usernames from one source IP |
| `detection.multiple_ip_threshold` | `3` | Distinct source IPs targeting one account |
| `detection.target_window_seconds` | `600` | Window for multi-target detections |

Set `reference_year` to the year represented in archived syslog files. Yearless syslog timestamps are interpreted as UTC, and year rollover is not inferred. Journal timestamps retain UTC and microsecond precision.

## Detection rules

- **Repeated failed logins:** at least the configured number of failures for the same username and source IP within the brute-force window.
- **Brute-force burst:** at least the configured number of failures from one IP within the brute-force window, across usernames.
- **Successful login after suspicious failures:** a success for the same username and source IP after the configured number of failures within the success lookback.
- **Multiple accounts targeted from one IP:** the configured number of distinct usernames receive failures from one IP within the target window. This is a password-spraying signal, not proof of intent.
- **One account targeted from multiple IPs:** failures against one username arrive from the configured number of distinct IPs within the target window. NAT, shared infrastructure, or distributed testing can produce this signal.

Each alert explains its threshold and window in its summary/metadata and links the events that triggered it. Severity is medium for multi-target patterns; existing rules use the shared count-based severity classifier. Reprocessing adds evidence to stable alerts and does not reopen resolved alerts.

## Dashboard and reports

```bash
SENTINEL_CONFIG=config.toml .venv/bin/streamlit run dashboard/app.py
.venv/bin/sentinel --config config.toml export incident.json --ids 1,2 --format json
.venv/bin/sentinel --config config.toml export incident.csv --ids 1,2 --format csv
```

The overview distinguishes offline analysis records from a monitoring checkpoint and shows the last successful collection, last event time, and source error when present. Start the monitor separately from the dashboard.

## Safe synthetic demonstration

This uses a temporary synthetic file with documentation-only IP addresses and does not read host authentication logs:

```bash
tmpdir=$(mktemp -d)
cat > "$tmpdir/synthetic-secure.log" <<'EOF'
Jan 01 00:00:01 demo sshd[100]: Failed password for demo-user from 192.0.2.44 port 2201 ssh2
Jan 01 00:00:02 demo sshd[101]: Failed password for demo-user from 192.0.2.44 port 2201 ssh2
Jan 01 00:00:03 demo sshd[102]: Failed password for demo-user from 192.0.2.44 port 2201 ssh2
Jan 01 00:00:04 demo sshd[103]: Failed password for demo-user from 192.0.2.44 port 2201 ssh2
Jan 01 00:00:05 demo sshd[104]: Failed password for demo-user from 192.0.2.44 port 2201 ssh2
EOF
.venv/bin/sentinel --config config.toml ingest "$tmpdir/synthetic-secure.log"
```

These are synthetic records, not operating-system telemetry. For a live demonstration, direct SENTINEL at an authorized log source with `monitor` and inspect the same configured database in the dashboard.

## Limitations and data handling

The syslog parser currently recognizes OpenSSH `Failed password`, `Invalid user`, and `Accepted ... for ...` records. Journal parsing filters to SSH service records and supports those same message forms; other PAM or SSH event formats are not inferred. The file monitor follows the configured active path. It detects inode replacement and truncation and starts at the new file's beginning, but it does not guarantee draining a renamed rotated file's unread tail if rotation occurs between polls. Journal access and retained history depend on host policy. Clock skew, missing records, NAT, shared accounts, and parser coverage affect detections. Signals can be false positives and do not prove compromise.

Raw authentication messages and journal metadata can contain sensitive data. Protect the SQLite database and exports. SENTINEL keeps collection local and has no threat-intelligence, geolocation, or network dependency.

## Tests

Run the deterministic, offline test suite with:

```bash
.venv/bin/pytest
```

Journal tests use mocked subprocess output and never query the host journal.
