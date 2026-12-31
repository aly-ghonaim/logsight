"""Alert export. Owner: Member 3.

Writes alerts and their evidence to a CSV file (data dictionary section 10).
"""
import csv
from pathlib import Path

from logsight.schema import Alert, Event

# The first six columns describe the alert, the rest describe one matched event.
COLUMNS = [
    "alert_id", "rule_id", "severity", "severity_score", "detection_time", "reason",
    "event_id", "timestamp_utc", "event_action", "username", "src_ip",
    "source_file", "source_record_id", "raw_record",
]


def export_alerts_csv(alerts: list[Alert], events: list[Event], path: Path) -> None:
    """Write one CSV row per (alert, matched event), including the raw_record,
    so an analyst can see the original evidence without the dashboard.
    """
    events_by_id = {}
    for event in events:
        events_by_id[event.event_id] = event

    # newline="" lets the csv module write the line endings itself. Without it,
    # Windows adds a blank line after every row.
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(COLUMNS)
        for alert in alerts:
            for event_id in alert.matched_event_ids:
                row = alert_cells(alert) + event_cells(event_id, events_by_id.get(event_id))
                writer.writerow([safe_cell(value) for value in row])


def alert_cells(alert: Alert) -> list:
    return [alert.alert_id, alert.rule_id, alert.severity, alert.severity_score,
            alert.detection_time, alert.reason]


def event_cells(event_id: str, event: Event | None) -> list:
    """The event half of a row. A missing event is a bug somewhere: show it, don't hide it."""
    if event is None:
        return [event_id, "", "", "", "", "", "", "(record not found)"]
    return [event.event_id, event.timestamp_utc, event.event_action.value, event.username,
            event.src_ip, event.source_file, event.source_record_id, event.raw_record]


def safe_cell(value):
    """Put ' in front of text that a spreadsheet would run as a formula.

    Threat: an attacker chooses the username they try, so they can put a formula in
    our logs and wait for an analyst to open the export in Excel (CSV injection).
    """
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value
