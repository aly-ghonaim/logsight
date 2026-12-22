"""SQLite storage and data-quality summary. Owner: Member 2.

Tables (data dictionary sections 2, 5, 6): events, ingest_issues, alerts, alert_events.
Uses the standard-library sqlite3 module only. Every query uses ? placeholders, never
string formatting, so a log line containing quotes or SQL cannot change the query.
"""
import sqlite3
from pathlib import Path

from logsight.schema import EVENT_FIELDS, Alert, Event, EventAction, IngestIssue

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_record_id INTEGER NOT NULL,
    raw_record TEXT NOT NULL,
    timestamp_utc TEXT,
    event_category TEXT NOT NULL,
    event_action TEXT NOT NULL,
    username TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    host TEXT,
    auth_method TEXT,
    extra TEXT
);
CREATE TABLE IF NOT EXISTS ingest_issues (
    source_type TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_record_id INTEGER NOT NULL,
    field TEXT NOT NULL,
    problem TEXT NOT NULL,
    UNIQUE (source_type, source_file, source_record_id, field, problem)
);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_score INTEGER NOT NULL,
    detection_time TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_events (
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
    event_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (alert_id, event_id)
);
"""

# Both statements are written out in full: no f-strings or % formatting in SQL, ever.
# The column order matches the Event fields in schema.py, because save() builds each
# row in EVENT_FIELDS order and load_events() zips the result with EVENT_FIELDS.
INSERT_EVENT = (
    "INSERT OR REPLACE INTO events (event_id, source_type, source_file, source_record_id, "
    "raw_record, timestamp_utc, event_category, event_action, username, src_ip, dst_ip, "
    "src_port, dst_port, host, auth_method, extra) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
SELECT_EVENTS = (
    "SELECT event_id, source_type, source_file, source_record_id, raw_record, "
    "timestamp_utc, event_category, event_action, username, src_ip, dst_ip, "
    "src_port, dst_port, host, auth_method, extra FROM events "
    "ORDER BY timestamp_utc IS NULL, timestamp_utc, event_id"
)


def connect(db: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(db))
    connection.executescript(SCHEMA)
    return connection


def save(db: Path, events: list[Event], issues: list[IngestIssue]) -> None:
    """Create the tables if needed and store events and ingest issues."""
    event_rows = []
    for event in events:
        row = []
        for name in EVENT_FIELDS:
            value = getattr(event, name)
            if isinstance(value, EventAction):
                value = value.value  # store "login_failed", not "EventAction.LOGIN_FAILED"
            row.append(value)
        event_rows.append(row)
    issue_rows = []
    for issue in issues:
        issue_rows.append((issue.source_type, issue.source_file, issue.source_record_id,
                           issue.field, issue.problem))

    connection = connect(db)
    with connection:  # one transaction: all saved, or nothing on error
        # IDs are deterministic, so loading the same file twice replaces, not duplicates.
        connection.executemany(INSERT_EVENT, event_rows)
        connection.executemany(
            "INSERT OR IGNORE INTO ingest_issues VALUES (?, ?, ?, ?, ?)", issue_rows)
    connection.close()


def load_events(db: Path) -> list[Event]:
    """Return all stored events, ordered by timestamp_utc (nulls last)."""
    connection = connect(db)
    rows = connection.execute(SELECT_EVENTS).fetchall()
    connection.close()

    events = []
    for row in rows:
        values = dict(zip(EVENT_FIELDS, row))
        values["event_action"] = EventAction(values["event_action"])
        events.append(Event(**values))
    return events


def save_alerts(db: Path, alerts: list[Alert]) -> None:
    """Store alerts and their matched event IDs (alert_events table)."""
    connection = connect(db)
    with connection:
        for alert in alerts:
            connection.execute(
                "INSERT OR REPLACE INTO alerts VALUES (?, ?, ?, ?, ?, ?)",
                (alert.alert_id, alert.rule_id, alert.severity, alert.severity_score,
                 alert.detection_time, alert.reason))
            connection.execute("DELETE FROM alert_events WHERE alert_id = ?", (alert.alert_id,))
            for position, event_id in enumerate(alert.matched_event_ids):
                connection.execute("INSERT INTO alert_events VALUES (?, ?, ?)",
                                   (alert.alert_id, event_id, position))
    connection.close()


def load_alerts(db: Path) -> list[Alert]:
    """Return all stored alerts with their matched event IDs."""
    connection = connect(db)
    alert_rows = connection.execute(
        "SELECT alert_id, rule_id, severity, severity_score, detection_time, reason "
        "FROM alerts ORDER BY detection_time, alert_id").fetchall()
    alerts = []
    for alert_id, rule_id, severity, score, detection_time, reason in alert_rows:
        id_rows = connection.execute(
            "SELECT event_id FROM alert_events WHERE alert_id = ? ORDER BY position",
            (alert_id,)).fetchall()
        matched = tuple(row[0] for row in id_rows)
        alerts.append(Alert(alert_id, rule_id, severity, score, detection_time, reason, matched))
    connection.close()
    return alerts


def quality_summary(db: Path) -> dict:
    """Counts for the data-quality report (data dictionary section 5):
    lines read, events created, lines skipped, issues by field and problem,
    and visibility limits such as 'firewall records have no host'.
    """
    connection = connect(db)
    events_created = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    # A skipped line is one that has an issue but no event (section 4).
    lines_skipped = connection.execute(
        "SELECT COUNT(*) FROM (SELECT DISTINCT source_type, source_file, source_record_id "
        "FROM ingest_issues i WHERE NOT EXISTS (SELECT 1 FROM events e "
        "WHERE e.source_type = i.source_type AND e.source_file = i.source_file "
        "AND e.source_record_id = i.source_record_id))").fetchone()[0]
    issue_rows = connection.execute(
        "SELECT field, problem, COUNT(*) FROM ingest_issues "
        "GROUP BY field, problem ORDER BY field, problem").fetchall()
    connection.close()

    issues_by_field = {}
    for field, problem, count in issue_rows:
        issues_by_field[f"{field} {problem}"] = count

    return {
        "lines_read": events_created + lines_skipped,
        "events_created": events_created,
        "lines_skipped": lines_skipped,
        "issues": issues_by_field,
        "visibility_limits": [
            "firewall records have no host",
            "SSH records have no destination IP or port",
        ],
    }
