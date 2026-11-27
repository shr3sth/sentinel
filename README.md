<p align="center">
  <img src="dashboard/assets/sentinel-logo.svg" alt="SENTINEL radar and signal wordmark" width="460">
</p>

<h1 align="center">SENTINEL</h1>

<p align="center"><strong>Linux security monitoring and SSH authentication threat detection.</strong><br>
Collect locally. Correlate transparently. Investigate with evidence.</p>

<p align="center">
  <a href="https://github.com/shr3sth/sentinel/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/shr3sth/sentinel/actions/workflows/ci.yml/badge.svg?branch=master"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/storage-SQLite-003B57?logo=sqlite&logoColor=white">
  <img alt="Dashboard" src="https://img.shields.io/badge/dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-222222?logo=linux&logoColor=white">
</p>

SENTINEL is a local analysis tool for supported SSH authentication records. It reads an authorized log file or the systemd journal, stores normalized events in SQLite, correlates configurable detection signals, and presents linked evidence in a Streamlit dashboard. It does not block connections or claim that a heuristic alert proves compromise.

## Why SENTINEL

Authentication records are useful when they can be reviewed together: repeated attempts, activity across accounts or source addresses, and a success after suspicious failures can be hard to see in raw logs. SENTINEL gives those records a reproducible local workflow, persistent checkpoints, explainable signals, and evidence that can be reviewed or exported.

## Capabilities

- Incremental file ingestion with partial-line buffering, restart checkpoints, truncation detection, and inode-aware rotation handling.
- Read-only systemd journal collection through `journalctl` JSON with resumable cursors.
- Five timestamp-windowed signals: repeated failures, source-level bursts, success after failures, multiple accounts from one source, and one account targeted from multiple sources.
- SQLite persistence for events, source state, alert lifecycle, and linked evidence.
- Local dashboard for overview, event review, alert investigation, and JSON/CSV exports.
- Isolated synthetic demonstration that never reads host logs or uses the configured database.

## Quick start

SENTINEL runs on compatible Linux distributions with Python 3.11 or newer. Install the prerequisites for your distribution, then create an isolated environment and run the synthetic demo:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e '.[dashboard,test]'
.venv/bin/sentinel demo
```

The demo writes synthetic records, alerts, evidence, and reports under `.sentinel-demo/`. It prints the local dashboard command. For the full walkthrough and safe reset behavior, see [Demo walkthrough](docs/demo-walkthrough.md).

### Distribution prerequisites

These examples cover common distributions; confirm that your Python version is at least 3.11. Older distribution releases may require installing a newer Python version separately.

**Ubuntu / Debian**

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv git
```

**Fedora**

```bash
sudo dnf install python3 python3-pip git
```

**Arch Linux**

```bash
sudo pacman -S --needed python python-pip git
```

Other distributions should use their native package manager to install equivalent prerequisites, including Python 3.11+, pip, and venv support. These examples do not cover every Linux distribution.

## Dashboard

The demo includes fixed timestamps, synthetic usernames, and documentation-only IP addresses, so it is safe to use for a portfolio walkthrough. Start the dashboard against its isolated database:

```bash
SENTINEL_CONFIG=.sentinel-demo/demo-config.toml \
  .venv/bin/streamlit run dashboard/app.py --server.address 127.0.0.1
```

Then review **Overview**, **Security Alerts**, **Authentication Events**, **Investigation**, and **Reports**. SENTINEL stores data; the dashboard only displays it and updates alert review status.

### Screenshots

The dashboard and CLI views below use the isolated synthetic demo data.

| Environment Overview | Security Alert Investigation |
| --- | --- |
| ![SENTINEL dashboard environment overview](docs/screenshots/overview.png) | ![SENTINEL security alert investigation with linked evidence](docs/screenshots/alert-investigation.png) |

| Authentication Event Explorer | Synthetic Demo Execution |
| --- | --- |
| ![SENTINEL authentication event explorer](docs/screenshots/authentication-events.png) | ![SENTINEL synthetic demo command output](docs/screenshots/demo-terminal.png) |

## Detection summary

| Signal | Default trigger | What it can indicate |
| --- | --- | --- |
| Repeated failures | 5 failures for the same account and source in 300 seconds | Repeated guessing or user error |
| Source burst | 10 failures from one source in 300 seconds | A rapid authentication burst across accounts |
| Success after failures | 5 prior failures for the same account and source within 900 seconds | A success following suspicious attempts |
| Multiple accounts from one source | 5 distinct accounts in 600 seconds | Possible password spraying |
| One account from multiple sources | 3 distinct sources in 600 seconds | Possible distributed targeting |

These are heuristic signals, not proof of compromise. NAT, VPNs, shared accounts, clock differences, missing records, and parser coverage can affect results. See the [detection rule reference](docs/detection-rules.md) for severity scaling, evidence behavior, and limitations.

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

**Stack:** Python 3.11+, SQLite, `journalctl`, Streamlit, pandas, setuptools, and pytest. Collection, parsing, detection, and persistence use the standard library. Dashboard and test dependencies are optional extras. SENTINEL has no telemetry or external threat-intelligence dependency.

## Installation and configuration

For a CLI-only installation, Python 3.11+, pip, and venv support are required:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/sentinel --help
```

For the dashboard and tests, install the optional extras:

```bash
.venv/bin/python -m pip install -e '.[dashboard,test]'
cp config.example.toml config.toml
```

Relative `database` and `auth_log_path` values in a config file are resolved relative to that file. `config.toml` is ignored by Git. Key settings are:

| Setting | Default | Purpose |
| --- | --- | --- |
| `database` | `sentinel.sqlite3` | Local event and alert database |
| `reference_year` | Current year | Year for yearless RFC 3164 timestamps, or `null` to skip them |
| `auth_log_path` | `/var/log/secure` | Default file source; commonly used on Fedora/RHEL-based systems |
| `monitoring_source` | `file` | Default source: `file` or `journal` |
| `monitor_poll_seconds` | `2` | File polling interval |
| `[detection]` thresholds/windows | See `config.example.toml` | Correlation boundaries |

Authentication log locations vary by distribution. Fedora/RHEL-based systems commonly use `/var/log/secure`; Debian/Ubuntu systems commonly use `/var/log/auth.log`. Other distributions may use a different path or rely primarily on the systemd journal. Set `auth_log_path` in your own `config.toml` to an accessible supported authentication log file when it differs from the default. For example:

```toml
auth_log_path = "/var/log/auth.log"
```

The existing default remains `/var/log/secure`. File-based ingestion is an alternative when you have an accessible supported authentication log file. Journal collection invokes `journalctl`, so it requires a systemd-based environment and suitable journal access; it is not available on every distribution or init system.

Example threshold overrides:

```toml
[detection]
failed_login_threshold = 5
brute_force_threshold = 10
brute_force_window_seconds = 300
success_after_failures_threshold = 5
success_after_failures_window_seconds = 900
multiple_user_threshold = 5
multiple_ip_threshold = 3
target_window_seconds = 600
```

## CLI examples

Put `--config` before the subcommand. Only ingest files you are authorized to review.

```bash
# One-time incremental analysis of a Fedora/RHEL-style auth log
.venv/bin/sentinel --config config.toml ingest /var/log/secure

# Debian or Ubuntu auth log
.venv/bin/sentinel --config config.toml ingest /var/log/auth.log

# Continuous foreground file monitoring; Ctrl+C stops it
.venv/bin/sentinel --config config.toml monitor

# Read-only systemd journal monitoring (requires systemd and journal access)
.venv/bin/sentinel --config config.toml monitor --source journal

# Export alert IDs and linked evidence
.venv/bin/sentinel --config config.toml export incident.json --ids 1,2 --format json
.venv/bin/sentinel --config config.toml export incident.csv --ids 1,2 --format csv
```

Repeated file ingestion processes only new complete lines. The file and journal adapters persist source checkpoints so they can resume after a restart. Journal access depends on the host's configured permissions; root is not inherently required. Journal monitoring requires `journalctl` in a systemd-based environment.

## Testing and CI

Run the deterministic local suite:

```bash
.venv/bin/pytest -q
.venv/bin/python -m compileall -q src dashboard tests
```

Tests use synthetic fixtures, temporary databases, and mocked journal subprocesses. They do not query host authentication logs or the real system journal. GitHub Actions runs the suite, compilation check, and wheel build on Python 3.11 through 3.14 for pushes and pull requests.

## Security and privacy

SENTINEL stores normalized authentication events, raw supported log lines, limited journal metadata, source checkpoints, alerts, and evidence links in its configured SQLite database. CSV/JSON reports may contain the same sensitive log details. Protect both files and use restrictive access to the host logs being collected. Newly created databases and report files use owner-only permissions.

The dashboard has no authentication; keep it bound to localhost unless it is protected by a suitable access layer. Collection is read-only and local. SENTINEL does not change authentication policy, elevate privileges, or send telemetry. CSV exports neutralize spreadsheet formula prefixes; JSON preserves raw evidence.

## Limitations

- The parser recognizes a limited set of OpenSSH `Failed password`, `Invalid user`, and `Accepted ... for ...` records; it does not infer other PAM or SSH messages.
- Yearless syslog timestamps are interpreted as UTC using `reference_year`; local timezone and year-rollover inference are not performed.
- A rotated file deleted or compressed before its unread tail is drained may leave records unavailable.
- If a persisted journal cursor expires after journal vacuuming, SENTINEL resumes at the current tail and reports a possible gap.
- SQLite is a local single-node store. Dashboard state reflects persisted monitor status and is not a process-liveness guarantee.

## Future development

Possible next steps include broader PAM parsing, retention controls, authenticated remote dashboard access, and packaging a systemd service. These are ideas, not implemented capabilities.

## License

SENTINEL is distributed under the [MIT License](LICENSE).
