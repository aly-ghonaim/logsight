"""Alert export. Owner: Member 3."""
from pathlib import Path

from logsight.schema import Alert, Event


def export_alerts_csv(alerts: list[Alert], events: list[Event], path: Path) -> None:
    """Write one CSV row per (alert, matched event), including the raw_record,
    so an analyst can see the original evidence without the dashboard.
    """
    raise NotImplementedError("Member 3")
