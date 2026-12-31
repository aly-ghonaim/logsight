"""SSH auth log loader. Owner: Member 2.

Mapping rules: docs/data_dictionary.md section 3, Source A.
"""
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path

from logsight.config import LOGSIGHT_YEAR
from logsight.schema import CATEGORY_BY_SOURCE, Event, EventAction, IngestIssue, make_event_id

SOURCE_TYPE = "ssh_auth"

# Explicit month table: strptime's %b depends on the machine's locale (a Windows
# laptop set to Arabic would fail), so we do not rely on it.
MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
          "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

# The only two messages we understand. Anything else is "unrecognised" (section 4).
# Groups: pid, Failed/Accepted, method, "invalid user " (optional), username, ip, port.
MESSAGE = re.compile(
    r"sshd(?:-session)?\[(\d+)\]: (Failed|Accepted) (password|publickey) for (invalid user )?(\S+)"
    r" from (\S+) port (\d+)"
)


def parse_syslog_time(month: str, day: str, clock: str) -> str | None:
    """'Nov', '4', '14:22:01' -> '2026-11-04T14:22:01Z', or None if it is not a valid time."""
    if month not in MONTHS or not day.isdigit():
        return None
    try:
        hour, minute, second = (int(part) for part in clock.split(":"))
        moment = datetime(LOGSIGHT_YEAR, MONTHS[month], int(day), hour, minute, second)
    except ValueError:
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def valid_ip(text: str) -> bool:
    """True if text is a real IPv4/IPv6 address (999.1.1.1 is not)."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def load_ssh(path: Path) -> tuple[list[Event], list[IngestIssue]]:
    """Read a syslog-style SSH auth file.

    Returns (events, issues). A line whose action cannot be determined gives
    an IngestIssue and no event. A line with a missing or invalid field gives
    an event plus one issue per problem (data dictionary sections 4 and 5).
    """
    path = Path(path)
    events: list[Event] = []
    issues: list[IngestIssue] = []

    lines = path.read_text(encoding="utf-8-sig").splitlines()
    for line_number, line in enumerate(lines, start=1):
        if line.strip() == "":
            continue  # blank lines (e.g. a trailing newline) are not records

        def issue(field: str, problem: str) -> None:
            issues.append(IngestIssue(SOURCE_TYPE, path.name, line_number, field, problem))

        match = MESSAGE.search(line)
        if match is None:
            issue("line", "unrecognised")  # no event: we cannot tell what happened
            continue

        pid, outcome, method, invalid_user, username, ip_text, port_text = match.groups()

        # Header: "Nov 24 14:22:01 webserver sshd[..]". split() copes with "Nov  4".
        header = line[: match.start()].split()
        timestamp = None
        host = None
        if len(header) >= 3:
            timestamp = parse_syslog_time(header[0], header[1], header[2])
        if len(header) >= 4:
            host = header[3]
        if timestamp is None:
            issue("timestamp_utc", "invalid" if header else "missing")
        if host is None:
            issue("host", "missing")

        src_ip = ip_text
        if not valid_ip(ip_text):
            src_ip = None  # stored as null so rules skip it; the issue keeps the evidence
            issue("src_ip", "invalid")

        action = EventAction.LOGIN_FAILED if outcome == "Failed" else EventAction.LOGIN_SUCCESS
        extra = {"pid": int(pid), "invalid_user": invalid_user is not None}

        events.append(Event(
            event_id=make_event_id(SOURCE_TYPE, line_number),
            source_type=SOURCE_TYPE,
            source_file=path.name,
            source_record_id=line_number,
            raw_record=line,
            timestamp_utc=timestamp,
            event_category=CATEGORY_BY_SOURCE[SOURCE_TYPE],
            event_action=action,
            username=username,
            src_ip=src_ip,
            src_port=int(port_text),
            host=host,
            auth_method=method,
            extra=json.dumps(extra),
        ))

    return events, issues
