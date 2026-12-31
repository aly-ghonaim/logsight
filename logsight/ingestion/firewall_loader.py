"""Firewall CSV loader. Owner: Member 2.

Mapping rules: docs/data_dictionary.md section 3, Source B.
"""
import csv
import ipaddress
import json
from datetime import datetime
from pathlib import Path

from logsight.ingestion.fortigate_loader import is_fortigate, load_fortigate
from logsight.schema import CATEGORY_BY_SOURCE, Event, EventAction, IngestIssue, make_event_id

SOURCE_TYPE = "firewall"
ACTIONS = {"allowed": EventAction.ALLOWED, "denied": EventAction.DENIED}


def parse_iso_utc(text: str) -> str | None:
    """Accept only '2026-11-24T14:20:30Z'. Explicit format, no guessing (section 1)."""
    try:
        moment = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def to_int(text: str) -> int | None:
    try:
        return int(text)
    except ValueError:
        return None


def load_firewall(path: Path) -> tuple[list[Event], list[IngestIssue]]:
    """Read a firewall log. Returns (events, issues).

    Our own CSV has a header on line 1. A FortiGate log goes to load_fortigate.
    """
    path = Path(path)
    events: list[Event] = []
    issues: list[IngestIssue] = []

    # utf-8-sig strips a byte-order mark that Excel adds, so the first column is
    # "timestamp", not "\ufefftimestamp".
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    if not lines:
        return events, issues
    if is_fortigate(lines[0]):
        return load_fortigate(path)
    header = next(csv.reader([lines[0]]))

    # Line 1 is the header, so data starts at line 2 (data dictionary section 2).
    for line_number, line in enumerate(lines[1:], start=2):
        if line.strip() == "":
            continue
        values = next(csv.reader([line]))
        row = {}
        for position, name in enumerate(header):
            value = values[position].strip() if position < len(values) else ""
            row[name] = value if value != "" else None

        def issue(field: str, problem: str) -> None:
            issues.append(IngestIssue(SOURCE_TYPE, path.name, line_number, field, problem))

        action_text = row.get("action")
        if action_text not in ACTIONS:
            # e.g. "dropped": no event, one issue (section 4).
            issue("event_action", "missing" if action_text is None else "unrecognised")
            continue

        timestamp = None
        if row.get("timestamp") is None:
            issue("timestamp_utc", "missing")
        else:
            timestamp = parse_iso_utc(row["timestamp"])
            if timestamp is None:
                issue("timestamp_utc", "invalid")

        ips = {}
        for field in ("src_ip", "dst_ip"):
            ips[field] = row.get(field)
            if ips[field] is None:
                issue(field, "missing")
                continue
            try:
                ipaddress.ip_address(ips[field])
            except ValueError:
                ips[field] = None
                issue(field, "invalid")

        dst_port = None
        if row.get("dst_port") is not None:
            dst_port = to_int(row["dst_port"])
            if dst_port is None:
                issue("dst_port", "invalid")

        extra = {}
        for name in ("protocol", "bytes_sent", "bytes_received"):
            value = row.get(name)
            if name != "protocol" and value is not None and to_int(value) is not None:
                value = to_int(value)
            extra[name] = value

        events.append(Event(
            event_id=make_event_id(SOURCE_TYPE, line_number),
            source_type=SOURCE_TYPE,
            source_file=path.name,
            source_record_id=line_number,
            raw_record=line,
            timestamp_utc=timestamp,
            event_category=CATEGORY_BY_SOURCE[SOURCE_TYPE],
            event_action=ACTIONS[action_text],
            src_ip=ips["src_ip"],
            dst_ip=ips["dst_ip"],
            dst_port=dst_port,
            extra=json.dumps(extra),
        ))

    return events, issues
