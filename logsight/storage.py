"""SQLite storage and data-quality summary. Owner: Member 2.

Tables (data dictionary sections 2, 5, 6): events, ingest_issues, alerts, alert_events.
Uses the standard-library sqlite3 module only.
"""
from pathlib import Path

from logsight.schema import Alert, Event, IngestIssue


def save(db: Path, events: list[Event], issues: list[IngestIssue]) -> None:
    """Create the tables if needed and store events and ingest issues."""
    raise NotImplementedError("Member 2")


def load_events(db: Path) -> list[Event]:
    """Return all stored events, ordered by timestamp_utc (nulls last)."""
    raise NotImplementedError("Member 2")


def save_alerts(db: Path, alerts: list[Alert]) -> None:
    """Store alerts and their matched event IDs (alert_events table)."""
    raise NotImplementedError("Member 2")


def load_alerts(db: Path) -> list[Alert]:
    """Return all stored alerts with their matched event IDs."""
    raise NotImplementedError("Member 2")


def quality_summary(db: Path) -> dict:
    """Counts for the data-quality report (data dictionary section 5):
    lines read, events created, lines skipped, issues by field and problem,
    and visibility limits such as 'firewall records have no host'.
    """
    raise NotImplementedError("Member 2")
