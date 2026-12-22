"""Streamlit dashboard. Owner: Member 4.

Run with: streamlit run logsight/dashboard/app.py
Reads the SQLite file produced by the CLI; never reads ground truth.
Shows event volume, alert totals, severity, searchable alerts, and the
original records behind a selected alert. Wording: alerts are
"indicators requiring analyst review".

Threat model: log lines are written partly by whoever is attacking (they choose
the username they try). So text that comes from a log is only shown with
st.text, st.code or st.dataframe, which never treat it as HTML or Markdown.
"""
import sqlite3
import sys
import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

# `streamlit run` puts only this file's folder on the import path, so add the project root.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from logsight import export, storage  # noqa: E402

LABEL = "indicator requiring analyst review"
SEVERITIES = ["critical", "high", "medium", "low"]
# One colour per severity, the same three as .streamlit/config.toml. Hex codes colour the
# table cells; the names are Streamlit's markdown colours for the same three.
SEVERITY_COLOURS = {"critical": "#D946A8", "high": "#F0525A", "medium": "#F29A3A", "low": "#E8C547"}
SEVERITY_NAMES = {"critical": "violet", "high": "red", "medium": "orange", "low": "yellow"}
BUCKETS = {  # shown name -> (pandas frequency, chart time unit, 24-hour axis labels)
    "minute": ("min", "yearmonthdatehoursminutes", "%H:%M"),
    "hour": ("h", "yearmonthdatehours", "%d %b %H:00"),
    "day": ("D", "yearmonthdate", "%d %b"),
}


# ---- data shaping (no Streamlit here, so it can be tested directly) ----------

def events_by_id(events: list) -> dict:
    lookup = {}
    for event in events:
        lookup[event.event_id] = event
    return lookup


def evidence(alert, lookup: dict) -> list:
    """The events behind one alert, oldest first."""
    records = []
    for event_id in alert.matched_event_ids:
        if event_id in lookup:
            records.append(lookup[event_id])
    records.sort(key=lambda event: event.timestamp_utc or "")
    return records


def first_value(records: list, name: str) -> str:
    """The first non-empty value of one field, for example the username behind an alert."""
    for event in records:
        value = getattr(event, name)
        if value is not None:
            return value
    return ""


def matches_search(alert, records: list, text: str) -> bool:
    """True if the text appears in the alert or anywhere in its evidence."""
    if text == "":
        return True
    searched = [alert.alert_id, alert.rule_id, alert.severity, alert.reason]
    for event in records:
        searched.append(event.raw_record)
        searched.append(event.username or "")
        searched.append(event.src_ip or "")
    return text.lower() in " ".join(searched).lower()


def filter_alerts(alerts: list, lookup: dict, severities, rule_ids, text: str) -> list:
    """Alerts that pass all three filters, most severe first."""
    kept = []
    for alert in alerts:
        if alert.severity not in severities:
            continue
        if alert.rule_id not in rule_ids:
            continue
        if not matches_search(alert, evidence(alert, lookup), text.strip()):
            continue
        kept.append(alert)
    kept.sort(key=lambda alert: (-alert.severity_score, alert.detection_time, alert.alert_id))
    return kept


def alert_rows(alerts: list, lookup: dict) -> list:
    """One table row per alert."""
    rows = []
    for alert in alerts:
        records = evidence(alert, lookup)
        rows.append({
            "severity": alert.severity,
            "score": alert.severity_score,
            "rule": alert.rule_id,
            "username": first_value(records, "username"),
            "source IP": first_value(records, "src_ip"),
            "detected (UTC)": alert.detection_time,
            "records": len(records),
            "label": LABEL,
        })
    return rows


def severity_style(value: str) -> str:
    """CSS for a severity cell: filled with its colour, dark text on top."""
    colour = SEVERITY_COLOURS.get(value)
    if colour is None:
        return ""
    return f"background-color: {colour}; color: #0B1016; font-weight: 600"


def severity_counts(alerts: list) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for alert in alerts:
        counts[alert.severity] += 1
    return counts


def default_bucket(events: list) -> str:
    """Minutes for a short capture, hours for up to three days, otherwise days."""
    times = []
    for event in events:
        if event.timestamp_utc is not None:
            times.append(event.timestamp_utc)
    if not times:
        return "hour"
    span = pd.Timestamp(max(times)) - pd.Timestamp(min(times))
    if span <= pd.Timedelta(hours=1):
        return "minute"
    if span <= pd.Timedelta(days=3):
        return "hour"
    return "day"


def volume_table(events: list, bucket: str) -> pd.DataFrame:
    """Events per time bucket, one column per source. Quiet buckets show as 0."""
    rows = []
    for event in events:
        if event.timestamp_utc is not None:  # flagged events have no time to plot
            rows.append({"time": event.timestamp_utc, "source": event.source_type})
    if not rows:
        return pd.DataFrame()

    frequency = BUCKETS[bucket][0]
    frame = pd.DataFrame(rows)
    # Dropping the timezone after parsing makes the chart show UTC, not the viewer's local time.
    times = pd.to_datetime(frame["time"], utc=True).dt.tz_localize(None)
    frame["time"] = times.dt.floor(frequency)
    table = frame.groupby(["time", "source"]).size().unstack(fill_value=0)
    every_bucket = pd.date_range(table.index.min(), table.index.max(), freq=frequency)
    return table.reindex(every_bucket, fill_value=0)


def selected_index(clicked_rows: list, count: int) -> int:
    """The row the analyst clicked, or the first (most severe) alert."""
    if clicked_rows and clicked_rows[0] < count:
        return clicked_rows[0]
    return 0


def export_bytes(alerts: list, events: list) -> bytes:
    """The CSV written by Member 3's exporter, as bytes for the download button."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "alerts.csv"
        export.export_alerts_csv(alerts, events, path)
        return path.read_bytes()


# ---- page sections -----------------------------------------------------------

def show_totals(events: list, alerts: list) -> None:
    """The key-indicator strip across the top, as in Splunk."""
    counts = severity_counts(alerts)
    with st.container(border=True):
        st.markdown("**Key indicators**")
        columns = st.columns(6)
        columns[0].metric("**EVENTS**", len(events))
        columns[1].metric("**ALERTS**", len(alerts))
        columns[2].metric(":violet[**CRITICAL**]", counts["critical"])
        columns[3].metric(":red[**HIGH**]", counts["high"])
        columns[4].metric(":orange[**MEDIUM**]", counts["medium"])
        columns[5].metric(":yellow[**LOW**]", counts["low"])


def show_volume(events: list) -> None:
    st.subheader("Event volume over time (UTC)")
    names = list(BUCKETS)
    bucket = st.selectbox("Group by", names, index=names.index(default_bucket(events)))
    table = volume_table(events, bucket)
    if table.empty:
        st.info("No event has a usable timestamp.")
        return

    _, time_unit, label_format = BUCKETS[bucket]
    # The chart wants one row per (time, source) instead of one column per source.
    rows = table.rename_axis("time").reset_index()
    rows = rows.melt(id_vars="time", var_name="source", value_name="events")
    st.vega_lite_chart(rows, {
        "mark": "bar",
        "encoding": {
            "x": {"field": "time", "type": "temporal", "timeUnit": time_unit,
                  "title": "time (UTC)", "axis": {"format": label_format}},
            "y": {"field": "events", "type": "quantitative"},
            "color": {"field": "source", "type": "nominal"},
        },
    })


def show_evidence(alert, lookup: dict) -> None:
    """Brief test 5: every alert shows the original records that caused it."""
    colour = SEVERITY_NAMES.get(alert.severity, "gray")  # severity comes from our rules, never from a log
    st.subheader(f"Evidence for this {alert.rule_id} alert (:{colour}[{alert.severity}], "
                 f"score {alert.severity_score})")
    st.info(f"This is an {LABEL}, not proof of compromise.")
    st.text(f"Alert id: {alert.alert_id}")
    st.text(alert.reason)

    records = evidence(alert, lookup)
    missing = len(alert.matched_event_ids) - len(records)
    if missing > 0:
        st.warning(f"{missing} matched record(s) are not in the database. Re-run the CLI.")

    table = []
    raw_lines = []
    for event in records:
        table.append({"time (UTC)": event.timestamp_utc, "event id": event.event_id,
                      "action": event.event_action.value, "username": event.username,
                      "source IP": event.src_ip, "file": event.source_file,
                      "line": event.source_record_id})
        raw_lines.append(event.raw_record)
    st.dataframe(table, hide_index=True)
    st.text("Original records, exactly as logged:")
    st.code("\n".join(raw_lines), language=None, wrap_lines=True)


def show_filters(columns: list, alerts: list) -> tuple:
    """Severity, rule and search boxes in the filter bar. Returns what the analyst picked."""
    rule_ids = sorted({alert.rule_id for alert in alerts})
    severities = columns[0].multiselect("Severity", SEVERITIES, default=SEVERITIES)
    rules = columns[1].multiselect("Rule", rule_ids, default=rule_ids)
    text = columns[2].text_input("Search alerts and evidence", key="search")
    return severities, rules, text


def show_alerts(events: list, alerts: list, shown: list, lookup: dict):
    """The alerts panel. Returns the alert to show evidence for, or None."""
    st.subheader("Alerts")
    if not alerts:
        st.info("No alerts in this database.")
        return None
    if not shown:
        st.info("No alerts match these filters.")
        return None

    st.caption(f"{len(shown)} of {len(alerts)} alerts. Click a row to see its original records.")
    table = pd.DataFrame(alert_rows(shown, lookup)).style.map(severity_style, subset=["severity"])
    clicked = st.dataframe(table, hide_index=True,
                           on_select="rerun", selection_mode="single-row")

    try:
        data = export_bytes(shown, events)
        st.download_button("Export the alerts shown (CSV)", data, "logsight_alerts.csv", "text/csv")
    except NotImplementedError:
        st.caption("CSV export is not available yet: export.py is not implemented.")
    return shown[selected_index(clicked.selection.rows, len(shown))]


def show_quality(quality: dict) -> None:
    st.subheader("Data quality")
    for name, value in quality.items():
        label = name.replace("_", " ")
        if isinstance(value, dict):
            rows = []
            for key, count in value.items():
                rows.append({label: str(key), "count": str(count)})
            st.dataframe(rows, hide_index=True)
        elif isinstance(value, list):
            st.text(label + ":\n" + "\n".join(f"  - {item}" for item in value))
        else:
            st.text(f"{label}: {value}")


def main() -> None:
    st.set_page_config(page_title="LogSight", layout="wide")
    st.title("LogSight")
    st.caption(f"Every alert is an {LABEL}, not proof of compromise.")

    # Filter bar across the top (Splunk style). The other boxes are filled in once the data loads.
    with st.container(border=True):
        bar = st.columns([2, 1.4, 1, 2])
    database = Path(bar[0].text_input("SQLite database", value="logsight.db", key="db"))
    if not database.is_file():  # check first: opening a missing path would create an empty file
        st.info("No database at this path. Create one with:")
        st.code("python -m logsight.cli run --ssh SSH_LOG --firewall FIREWALL_CSV --db logsight.db")
        return

    try:
        events = storage.load_events(database)
        alerts = storage.load_alerts(database)
        quality = storage.quality_summary(database)
    except NotImplementedError:
        st.warning("storage.py is not implemented yet, so there is nothing to show.")
        return
    except sqlite3.Error as error:
        st.error(f"This file could not be read as a LogSight database: {error}")
        return

    severities, rules, text = show_filters(bar[1:], alerts)
    lookup = events_by_id(events)
    shown = filter_alerts(alerts, lookup, severities, rules, text)

    show_totals(events, alerts)
    # Panel grid: alerts beside the volume chart, then evidence and data quality full width.
    left, right = st.columns([3, 2], gap="medium")
    with left.container(border=True):
        selected = show_alerts(events, alerts, shown, lookup)
    with right.container(border=True):
        show_volume(events)
    if selected is not None:
        with st.container(border=True):
            show_evidence(selected, lookup)
    with st.container(border=True):
        show_quality(quality)


if __name__ == "__main__":
    main()
