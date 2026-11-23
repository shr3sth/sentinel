"""Read-only SOC dashboard for locally stored SENTINEL data."""
from __future__ import annotations

import os
import tempfile
import base64
from datetime import timedelta
from pathlib import Path

import pandas as pd
import streamlit as st

from sentinel.config import load_config
from sentinel.reporting import export_report
from sentinel.storage import Store
from sentinel.visuals import ASCII_BANNERS, PALETTE, dashboard_css, escape_html, icon, state_banner

LOGO_PATH = Path(__file__).parent / "assets" / "sentinel-logo.svg"
MARK_PATH = Path(__file__).parent / "assets" / "sentinel-mark.svg"
LOGO_DATA = base64.b64encode(LOGO_PATH.read_bytes()).decode("ascii")
st.set_page_config(page_title="SENTINEL | Security Operations", page_icon=str(MARK_PATH), layout="wide")
st.markdown(f"<style>{dashboard_css()}</style>", unsafe_allow_html=True)
st.markdown(f'<div class="masthead"><img class="masthead-logo" src="data:image/svg+xml;base64,{LOGO_DATA}" alt="SENTINEL"><span class="masthead-label">SECURITY OPERATIONS</span></div>', unsafe_allow_html=True)

config = load_config(os.environ.get("SENTINEL_CONFIG"))
with st.sidebar:
    st.markdown(f'<img class="brand-logo" src="data:image/svg+xml;base64,{LOGO_DATA}" alt="SENTINEL radar and signal wordmark">', unsafe_allow_html=True)
    st.caption("TACTICAL SECURITY MONITOR")
    st.divider()
    page = st.radio("Workspace", ["Overview", "Security Alerts", "Authentication Events", "Investigation", "Reports"], label_visibility="collapsed")
    st.divider()
    st.markdown('<span class="eyebrow">Alert filters</span>', unsafe_allow_html=True)
    severity_filter = st.multiselect("Severity", ["critical", "high", "medium", "low"], default=["critical", "high", "medium", "low"])
    status_filter = st.multiselect("Status", ["open", "investigating", "resolved", "false_positive"], default=["open", "investigating", "resolved", "false_positive"])
    st.caption(f"Database · {config.database}")

def frame(rows):
    return pd.DataFrame([dict(row) for row in rows])

def heading(kicker, title, description, icon_name="radar"):
    st.markdown(f'<div class="eyebrow">{kicker}</div><div class="page-heading">{icon(icon_name, size=25)}<div class="page-title">{title}</div></div><div class="subtle">{description}</div>', unsafe_allow_html=True)

def pill_color(value):
    return PALETTE.get(value, PALETTE["muted"])

def severity_table_style(table):
    def severity_style(value):
        color = pill_color(str(value).lower())
        return f"color:{color};font-weight:700"
    def status_style(value):
        status = str(value).lower()
        color = PALETTE["healthy"] if status == "resolved" else PALETTE["medium"] if status == "investigating" else PALETTE["muted"]
        return f"color:{color};font-weight:600"
    styler = table.style
    if "Severity" in table.columns:
        styler = styler.map(severity_style, subset=["Severity"])
    if "Status" in table.columns:
        styler = styler.map(status_style, subset=["Status"])
    return styler

with Store(config.database) as store:
    events = store.query_events(limit=100000)
    all_alerts = store.query_alerts()
    total_events = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    event_counts = {row["event_type"]: row["total"] for row in store.conn.execute("SELECT event_type, COUNT(*) AS total FROM events GROUP BY event_type")}
    failures = event_counts.get("failure", 0)
    successes = event_counts.get("success", 0)
    top_sources = list(store.conn.execute("SELECT source_ip, COUNT(*) AS total FROM events WHERE source_ip IS NOT NULL AND source_ip != '' GROUP BY source_ip ORDER BY total DESC LIMIT 8"))
    source_states = list(store.conn.execute("SELECT * FROM source_checkpoints ORDER BY updated_at_utc DESC"))
    alerts = [r for r in all_alerts if r["severity"] in severity_filter and r["status"] in status_filter]
    events_df = frame(events)
    alerts_df = frame(all_alerts)
    if not events_df.empty:
        events_df["timestamp_utc"] = pd.to_datetime(events_df["timestamp_utc"], utc=True, errors="coerce")

    if page == "Overview":
        heading("SECURITY OPERATIONS / OVERVIEW", "Environment overview", "Offline analysis and monitoring activity from the local SENTINEL database.", "overview")
        active_state = source_states[0] if source_states else None
        if active_state:
            source_label = "systemd journal" if active_state["source_id"].startswith("journal:") else "authentication log file"
            status_label = "Source error" if active_state["error"] else f'Last recorded monitor state: {active_state["monitoring_state"]}'
            details = f'{status_label} · {source_label} · last collection {active_state["last_success_utc"] or "not yet successful"} · last event {active_state["last_event_utc"] or "none"}.'
            if active_state["error"]:
                details += f' Error: {active_state["error"]}'
            st.markdown(state_banner("informational" if active_state["error"] else "monitoring", details), unsafe_allow_html=True)
        elif events:
            st.markdown(state_banner("monitoring", f"Offline analysis data · {total_events:,} stored authentication events · {len(all_alerts):,} stored alerts."), unsafe_allow_html=True)
        else:
            st.markdown(state_banner("informational", "No authentication telemetry is stored yet. Run offline ingestion or start monitoring to begin review."), unsafe_allow_html=True)
        st.write("")
        critical_high = sum(r["severity"] in {"critical", "high"} for r in all_alerts)
        cols = st.columns(5)
        for col, label, value in zip(cols, ["Authentication events", "Total alerts", "Critical / high", "Failed logins", "Successful logins"], [total_events, len(all_alerts), critical_high, failures, successes]):
            col.metric(label, f"{value:,}")
        st.write("")
        if not events_df.empty:
            left, right = st.columns([1.5, 1])
            with left:
                st.subheader("Authentication activity")
                period = events_df.dropna(subset=["timestamp_utc"]).set_index("timestamp_utc").resample("1h")["id"].count().rename("Events")
                if not period.empty:
                    st.line_chart(period, color=PALETTE["low"], height=260)
                else:
                    st.info("No timestamped authentication activity is available.")
            with right:
                st.subheader("Outcome distribution")
                outcome = pd.Series({"Failed": failures, "Successful": successes}, dtype="int64")
                st.bar_chart(outcome, color=PALETTE["cyan"], height=260)
            left, right = st.columns([1, 1])
            with left:
                st.subheader("Alert severity")
                if alerts_df.empty:
                    st.info("No detections have been stored yet.")
                else:
                    severity_counts = alerts_df["severity"].value_counts().reindex(["critical", "high", "medium", "low"], fill_value=0)
                    severity_data = [{"severity": name, "alerts": int(count)} for name, count in severity_counts.items()]
                    st.vega_lite_chart({
                        "data": {"values": severity_data}, "height": 220,
                        "mark": {"type": "bar", "cornerRadiusTopLeft": 3, "cornerRadiusTopRight": 3},
                        "encoding": {
                            "x": {"field": "severity", "type": "nominal", "sort": ["critical", "high", "medium", "low"], "axis": {"title": None, "labelColor": PALETTE["muted"], "domainColor": PALETTE["border"], "tickColor": PALETTE["border"]}},
                            "y": {"field": "alerts", "type": "quantitative", "axis": {"title": None, "labelColor": PALETTE["muted"], "gridColor": PALETTE["border"]}},
                            "color": {"field": "severity", "type": "nominal", "scale": {"domain": ["critical", "high", "medium", "low"], "range": [PALETTE["critical"], PALETTE["high"], PALETTE["medium"], PALETTE["low"]]}, "legend": None},
                            "tooltip": [{"field": "severity", "type": "nominal"}, {"field": "alerts", "type": "quantitative"}],
                        },
                    }, width="stretch")
            with right:
                st.subheader("Top source IPs")
                sources = pd.Series({row["source_ip"]: row["total"] for row in top_sources}, dtype="int64")
                if sources.empty:
                    st.info("Source IP addresses are not available in stored events.")
                else:
                    st.bar_chart(sources, color=PALETTE["cyan"], height=230)
        else:
            pass
        st.subheader("Recent alerts")
        if all_alerts:
            recent = frame(all_alerts[:5]).rename(columns={"created_at_utc":"Timestamp", "title":"Detection rule", "severity":"Severity", "username":"Identity", "source_ip":"Source IP", "status":"Status"})
            st.dataframe(severity_table_style(recent[["id", "Timestamp", "Detection rule", "Severity", "Identity", "Source IP", "Status"]]), hide_index=True, width="stretch")
        else:
            st.info("No detection alerts are stored. This view reflects the current database.")

    elif page == "Security Alerts":
        heading("DETECTION / ALERT QUEUE", "Security alerts", "Review explainable detections and their linked evidence.", "alerts")
        if not alerts:
            st.markdown(state_banner("informational", "No alerts match the selected severity and status filters."), unsafe_allow_html=True)
        else:
            priority = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            highest = min(alerts, key=lambda item: priority.get(item["severity"], 4))
            severity = highest["severity"] if highest["severity"] in ASCII_BANNERS else "informational"
            st.markdown(state_banner(severity, f'{len(alerts):,} matching alerts · Highest visible severity: {highest["severity"].upper()} · {highest["title"]}.'), unsafe_allow_html=True)
            table = frame(alerts)
            table = table.rename(columns={"created_at_utc":"Timestamp", "title":"Detection rule", "severity":"Severity", "username":"Identity", "source_ip":"Source IP", "status":"Status"})
            st.dataframe(severity_table_style(table[["id", "Timestamp", "Detection rule", "Severity", "Identity", "Source IP", "Status"]]), hide_index=True, width="stretch")
            choices = {f'#{r["id"]} · {r["severity"].upper()} · {r["title"]}': r for r in alerts}
            selected_label = st.selectbox("Alert details", list(choices))
            alert = choices[selected_label]
            st.markdown(f'<div class="severity-heading">{icon(alert["severity"] if alert["severity"] in {"critical", "high", "medium", "low"} else "low", pill_color(alert["severity"]))}<span>{escape_html(alert["severity"]).upper()} · {escape_html(alert["title"])}</span></div>', unsafe_allow_html=True)
            st.text(alert["summary"])
            status_icon = "resolved" if alert["status"] == "resolved" else "investigation" if alert["status"] == "investigating" else "radar"
            status_color = PALETTE["healthy"] if alert["status"] == "resolved" else PALETTE["medium"] if alert["status"] == "investigating" else PALETTE["muted"]
            st.markdown(f'<div class="technical">{icon(status_icon, status_color, 15)} &nbsp;Status: {escape_html(alert["status"].replace("_", " ")).upper()} &nbsp; · &nbsp; Rule: {escape_html(alert["rule_id"])} &nbsp; · &nbsp; Window: {escape_html(alert["window_start_utc"])} — {escape_html(alert["window_end_utc"])}</div>', unsafe_allow_html=True)
            descriptions = {
                "repeated_failures": "Failure threshold for the same username and source IP within the configured burst window.",
                "brute_force_burst": "Failure threshold from one source IP within the configured burst window, across usernames.",
                "success_after_failures": "A success for the same username and source IP followed the configured number of failures within the lookback.",
                "multiple_users_from_ip": "Distinct usernames received failures from one source IP within the target window; this can indicate password spraying.",
                "multiple_ips_for_user": "One username received failures from distinct source IPs within the target window; shared infrastructure can also explain this.",
            }
            st.caption(descriptions.get(alert["rule_id"], "Detection rule description is not available."))
            evidence = store.evidence(alert["id"])
            if evidence:
                st.markdown('<div class="evidence-label">Linked Detection Evidence</div>', unsafe_allow_html=True)
                st.dataframe(frame(evidence).drop(columns=["raw_line"], errors="ignore"), hide_index=True, width="stretch")
            else:
                st.info("No linked evidence records are available for this alert.")
            status_options = ["open", "investigating", "resolved", "false_positive"]
            new_status = st.selectbox("Review status", status_options, index=status_options.index(alert["status"]), key=f"status-{alert['id']}")
            if st.button("Save alert status", key=f"save-{alert['id']}"):
                store.set_status(alert["id"], new_status)
                st.rerun()

    elif page == "Authentication Events":
        heading("TELEMETRY / AUTHENTICATION", "Authentication events", "Search and inspect normalized SSH authentication records.", "events")
        if events_df.empty:
            st.markdown(state_banner("informational", "No authentication events are stored yet. Ingest an auth.log or secure file to populate the event explorer."), unsafe_allow_html=True)
        else:
            c1, c2, c3 = st.columns([1, 1, 2])
            types = c1.multiselect("Event type", ["failure", "success"], default=["failure", "success"])
            min_date = events_df["timestamp_utc"].min().date()
            max_date = events_df["timestamp_utc"].max().date()
            span = c2.date_input("Time range", value=(min_date, max_date), min_value=min_date, max_value=max_date)
            search = c3.text_input("Search identity, IP, host, or message")
            filtered = events_df[events_df["event_type"].isin(types)]
            if isinstance(span, tuple) and len(span) == 2:
                start = pd.Timestamp(span[0], tz="UTC")
                end = pd.Timestamp(span[1] + timedelta(days=1), tz="UTC")
                filtered = filtered[(filtered["timestamp_utc"] >= start) & (filtered["timestamp_utc"] < end)]
            if search.strip():
                mask = filtered[["username", "source_ip", "host", "message"]].fillna("").astype(str).apply(lambda col: col.str.contains(search.strip(), case=False, regex=False)).any(axis=1)
                filtered = filtered[mask]
            st.caption(f"{len(filtered):,} matching event(s)")
            if len(events) >= 100000:
                st.caption("Showing the newest 100,000 stored records.")
            display_cols = ["id", "timestamp_utc", "event_type", "username", "source_ip", "source_port", "host", "service", "message"]
            event_table = filtered[display_cols].sort_values("timestamp_utc", ascending=False)
            event_table_style = event_table.style.map(lambda value: f'color:{PALETTE["healthy"]};font-weight:700' if value == "success" else f'color:{PALETTE["critical"]};font-weight:700', subset=["event_type"])
            technical_columns = [column for column in ["username", "source_ip", "source_port", "host", "service"] if column in event_table.columns]
            event_table_style = event_table_style.set_properties(subset=technical_columns, **{"font-family": "ui-monospace,SFMono-Regular,Consolas,monospace"})
            st.dataframe(event_table_style, hide_index=True, width="stretch")
            event_ids = filtered["id"].tolist()
            if event_ids:
                event_id = st.selectbox("Inspect event", event_ids, format_func=lambda value: f'{filtered.loc[filtered["id"] == value, "event_type"].iloc[0].upper()} · event #{value}')
                row = filtered[filtered["id"] == event_id].iloc[0]
                event_kind = "success" if row["event_type"] == "success" else "failure"
                event_color = PALETTE["healthy"] if event_kind == "success" else PALETTE["critical"]
                st.markdown(f'<div class="severity-heading event-{event_kind}">{icon(event_kind, event_color)}<span>{event_kind.upper()} AUTHENTICATION · EVENT #{event_id}</span></div>', unsafe_allow_html=True)
                st.markdown('<div class="evidence-label">Event details</div>', unsafe_allow_html=True)
                with st.expander("Event details", expanded=True):
                    detail = {key: (value.isoformat() if hasattr(value, "isoformat") else value) for key, value in row.to_dict().items() if key != "raw_line"}
                    st.json(detail)
                    st.caption("Raw log line")
                    st.code(row["raw_line"], language=None)

    elif page == "Investigation":
        heading("CASE WORK / INVESTIGATION", "Investigate an alert", "Trace a detection to its stored authentication evidence.", "investigation")
        if not all_alerts:
            st.markdown(state_banner("informational", "There are no alerts to investigate. Alerts appear when stored events meet a detection rule."), unsafe_allow_html=True)
        else:
            choice_map = {f'#{r["id"]} · {r["severity"].upper()} · {r["title"]} · {r["status"]}': r for r in all_alerts}
            alert = choice_map[st.selectbox("Select alert", list(choice_map))]
            st.markdown(state_banner("investigation", f'Investigation context · {alert["severity"].upper()} severity · {alert["rule_id"]} · status {alert["status"].replace("_", " ")}.', color_override=pill_color(alert["severity"]), heading_override=f'{alert["severity"].upper()} PRIORITY · INVESTIGATION REQUIRED'), unsafe_allow_html=True)
            st.text(alert["title"])
            st.text(alert["summary"])
            st.text(f'Rule {alert["rule_id"]} · {alert["window_start_utc"]} — {alert["window_end_utc"]}')
            evidence = store.evidence(alert["id"])
            if evidence:
                ev = frame(evidence)
                st.metric("Linked authentication records", len(ev))
                st.markdown('<div class="evidence-label">Linked event timeline · database evidence</div>', unsafe_allow_html=True)
                st.dataframe(ev[["timestamp_utc", "event_type", "evidence_role", "username", "source_ip", "source_port", "message"]], hide_index=True, width="stretch")
                st.markdown('<div class="evidence-label">Evidence sequence</div>', unsafe_allow_html=True)
                for _, item in ev.iterrows():
                    st.text(f'{item["timestamp_utc"]} · {item["event_type"]} · {item["username"] or "Unknown identity"} · {item["source_ip"] or "No source IP"} · {item["evidence_role"]}')
            else:
                st.info("This alert has no linked authentication records, so no event correlation can be shown.")

    else:  # Reports
        heading("OUTPUT / REPORTING", "Reports", "Export selected alert records with the evidence stored for each detection.", "reports")
        if not all_alerts:
            st.markdown(state_banner("informational", "No alerts are available to export. Reports contain only records already stored in SQLite."), unsafe_allow_html=True)
        else:
            choices = {f'#{r["id"]} · {r["severity"].upper()} · {r["title"]} · {r["status"]}': int(r["id"]) for r in all_alerts}
            chosen = st.multiselect("Alerts to include", list(choices), default=list(choices))
            ids = [choices[item] for item in chosen]
            if ids:
                evidence_count = sum(len(store.evidence(alert_id)) for alert_id in ids)
                st.markdown(state_banner("report", f"Report package prepared from {len(ids):,} selected alert(s) and {evidence_count:,} linked evidence record(s). Choose CSV or JSON below."), unsafe_allow_html=True)
                col_json, col_csv = st.columns(2)
                for col, fmt, mime in [(col_json, "json", "application/json"), (col_csv, "csv", "text/csv")]:
                    with tempfile.NamedTemporaryFile(suffix=f".{fmt}") as tmp:
                        export_report(store, ids, tmp.name, fmt)
                        with open(tmp.name, "rb") as handle:
                            content = handle.read()
                    col.markdown(f'{icon("reports", PALETTE["cyan"])} &nbsp; **{fmt.upper()} export ready**', unsafe_allow_html=True)
                    col.download_button(f"Download {fmt.upper()} report", content, f"sentinel-report.{fmt}", mime, width="stretch")
            else:
                st.info("Select at least one alert to prepare a report.")
