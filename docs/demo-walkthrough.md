# Synthetic demonstration walkthrough

The demo writes seven fixed-time synthetic SSH records, three alert types, linked evidence, and JSON/CSV reports into `.sentinel-demo/` (or a directory you specify). The source IP is in the documentation-only `192.0.2.0/24` range. The workflow does not read host authentication logs or use the configured database.

## Run it

From the repository root, after installing SENTINEL and its dashboard extra:

```bash
sentinel demo
```

The command prints the event count, rule IDs, evidence count, report paths, and a dashboard launch command. It uses fixed event timestamps so the resulting reports are repeatable. The expected detections are repeated failures, a brute-force burst, and a success following failures.

## Inspect the records and reports

The generated files are:

- `.sentinel-demo/synthetic-auth.log` — labelled synthetic source records.
- `.sentinel-demo/demo.sqlite3` — isolated event, checkpoint, alert, and evidence database.
- `.sentinel-demo/report.json` and `.sentinel-demo/report.csv` — exported alerts and linked evidence.
- `.sentinel-demo/demo-config.toml` — configuration pointing at the isolated database.

Use the dashboard command printed by the demo. In a source checkout it is equivalent to:

```bash
SENTINEL_CONFIG=.sentinel-demo/demo-config.toml .venv/bin/streamlit run dashboard/app.py --server.address 127.0.0.1
```

Open the local Streamlit URL, then inspect **Overview**, **Security Alerts**, **Investigation**, and **Reports**. The Reports page can prepare fresh downloads from the stored evidence.

## Repeat or reset

The demo refuses to overwrite an existing marked demo directory. Rebuild only its known artifacts with deliberate confirmation on the command line:

```bash
sentinel demo --reset
```

Reset requires SENTINEL's marker and retains unrelated files in the directory. Choose a separate `--directory` if you want to preserve an earlier run.
