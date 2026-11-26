# Dashboard screenshot capture guide

Capture only the local synthetic demo database. Do not use a personal database, a host authentication log, or real account details in repository screenshots.

## Start the synthetic dashboard

From the repository root, create the demo if it does not already exist, then run the dashboard:

```bash
.venv/bin/sentinel demo
SENTINEL_CONFIG=.sentinel-demo/demo-config.toml \
  .venv/bin/streamlit run dashboard/app.py --server.address 127.0.0.1
```

Open the local Streamlit address printed in the terminal. Set the browser viewport to 1440 × 900 or a similar landscape size. Keep the browser zoom at 100% and use the dark dashboard theme.

## Capture these real application views

Save PNG screenshots into `docs/screenshots/` with these filenames:

1. `overview.png` — the overview page showing synthetic event and alert counts.
2. `alert-investigation.png` — open Security Alerts, select a synthetic alert, and include its severity, explanation, and evidence table.
3. `authentication-events.png` — show the synthetic event explorer and event details.
4. `demo-terminal.png` — run `.venv/bin/sentinel demo --directory /tmp/sentinel-demo-capture` in a terminal and capture the actual command output.

On Fedora GNOME, use **Print Screen** to select the application area, then save or move the capture to the matching filename. Review each image at full size for personal information before adding it to Git. Crop browser chrome only if needed; do not alter the displayed application data or compose UI elements from multiple states.

After capture, add the Overview image near the top-level dashboard section in `README.md`, link the investigation and event views from the screenshot section, and confirm every image shows only SENTINEL's fixed synthetic data. The demo can be rebuilt safely with `sentinel demo --reset`.
