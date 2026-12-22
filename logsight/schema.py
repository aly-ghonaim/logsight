"""The common event schema: the shared contract between every module.

Field names and allowed values come from docs/data_dictionary.md.
Owner: Member 1. Change this file only by team agreement, in its own PR.
"""
from dataclasses import dataclass, fields
from enum import Enum


class EventAction(str, Enum):
    """Controlled vocabulary: a typo here fails loudly instead of silently breaking a rule."""

    LOGIN_FAILED = "login_failed"
    LOGIN_SUCCESS = "login_success"
    ALLOWED = "allowed"
    DENIED = "denied"


CATEGORY_BY_SOURCE = {"ssh_auth": "authentication", "firewall": "network_connection"}

# Rules must skip events missing any of these (data dictionary section 2).
REQUIRED_FIELDS = {
    "authentication": ("timestamp_utc", "username", "src_ip", "event_action"),
    "network_connection": ("timestamp_utc", "src_ip", "dst_ip", "event_action"),
}


def make_event_id(source_type: str, source_record_id: int) -> str:
    """Deterministic ID, so reruns give the same IDs and ground truth can join on them."""
    return f"{source_type}:{source_record_id}"


@dataclass(frozen=True)
class Event:
    """One normalised log record. frozen=True: nothing may modify an event after ingestion."""

    event_id: str
    source_type: str
    source_file: str
    source_record_id: int
    raw_record: str
    timestamp_utc: str | None  # ISO 8601 UTC, e.g. "2026-11-24T14:22:01Z"
    event_category: str
    event_action: EventAction
    username: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    host: str | None = None
    auth_method: str | None = None
    extra: str | None = None  # JSON text for fields no rule uses

    def is_complete(self) -> bool:
        """True if every required field for this category is present."""
        return all(getattr(self, name) is not None for name in REQUIRED_FIELDS[self.event_category])


@dataclass(frozen=True)
class IngestIssue:
    """A problem found while reading one source line (feeds the data-quality summary)."""

    source_type: str
    source_file: str
    source_record_id: int
    field: str
    problem: str  # "missing", "invalid" or "unrecognised"


@dataclass(frozen=True)
class Alert:
    """An indicator requiring analyst review, never proof of compromise."""

    alert_id: str
    rule_id: str  # "R1" or "R2"
    severity: str  # "low", "medium", "high" or "critical"
    severity_score: int
    detection_time: str  # timestamp of the event that completed the pattern
    reason: str
    matched_event_ids: tuple[str, ...]


EVENT_FIELDS = [f.name for f in fields(Event)]
