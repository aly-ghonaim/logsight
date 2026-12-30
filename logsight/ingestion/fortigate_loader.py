"""FortiGate traffic log loader. Owner: Member 2.

Mapping rules: docs/data_dictionary.md section 3, Source C.
Reads log files only. It never connects to a firewall and never changes one.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from logsight.ingestion.ssh_loader import valid_ip
from logsight.schema import CATEGORY_BY_SOURCE, Event, EventAction, IngestIssue, make_event_id

# Same source type as the CSV: both are firewall records, and rule R2 reads both.
SOURCE_TYPE = "firewall"

# key=value or key="value with spaces". A quoted value is taken whole, so text inside it
# such as user="x action=accept" cannot pretend to be another field.
PAIR = re.compile(r'(\w+)=("[^"]*"|[^\s,]*)')

# The firewall policy let the session through for all of these except "deny". "dns" and
# "ip-conn" report a failed lookup or connection, not a policy decision, so they are left out.
ACTIONS = {
    "deny": EventAction.DENIED,
    "accept": EventAction.ALLOWED,
    "start": EventAction.ALLOWED,
    "close": EventAction.ALLOWED,
    "timeout": EventAction.ALLOWED,
    "client-rst": EventAction.ALLOWED,
    "server-rst": EventAction.ALLOWED,
}
PROTOCOLS = {"1": "icmp", "6": "tcp", "17": "udp"}


def is_fortigate(line: str) -> bool:
    """True if the line looks like a FortiGate log and not our CSV header."""
    return "logid=" in line and "type=" in line


def read_pairs(line: str) -> dict:
    """Turn 'srcip=192.0.2.45 action="deny"' into a dict. The first value of a key wins."""
    pairs = {}
    for key, value in PAIR.findall(line):
        value = value.strip('"')
        if key not in pairs and value != "":
            pairs[key] = value
    return pairs


def fortigate_time(pairs: dict) -> str | None:
    """Return the time in UTC, or None if the line does not give a time we can trust.

    'eventtime' counts from 1970 in UTC: 10 digits are seconds, longer numbers add
    smaller units. Without it we need date, time and tz. Date and time alone are the
    firewall's local time, so they are not used without the time zone.
    """
    try:
        event_time = pairs.get("eventtime", "")
        if event_time.isdigit() and len(event_time) >= 10:
            moment = datetime.fromtimestamp(int(event_time[:10]), timezone.utc)
        else:
            text = f"{pairs['date']} {pairs['time']} {pairs['tz']}"
            moment = datetime.strptime(text, "%Y-%m-%d %H:%M:%S %z").astimezone(timezone.utc)
    except (KeyError, ValueError):
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def load_fortigate(path: Path) -> tuple[list[Event], list[IngestIssue]]:
    """Read a FortiGate log file, one record per line. Returns (events, issues)."""
    path = Path(path)
    events: list[Event] = []
    issues: list[IngestIssue] = []

    lines = path.read_text(encoding="utf-8-sig").splitlines()
    for line_number, line in enumerate(lines, start=1):
        if line.strip() == "":
            continue

        def issue(field: str, problem: str) -> None:
            issues.append(IngestIssue(SOURCE_TYPE, path.name, line_number, field, problem))

        pairs = read_pairs(line)
        if pairs.get("type") != "traffic":
            issue("line", "unrecognised")  # system and web-filter logs are not connections
            continue
        if pairs.get("action") not in ACTIONS:
            issue("event_action", "unrecognised" if "action" in pairs else "missing")
            continue

        timestamp = fortigate_time(pairs)
        if timestamp is None:
            has_time = "eventtime" in pairs or ("date" in pairs and "time" in pairs and "tz" in pairs)
            issue("timestamp_utc", "invalid" if has_time else "missing")

        ips = {}
        for field, key in (("src_ip", "srcip"), ("dst_ip", "dstip")):
            ips[field] = pairs.get(key)
            if ips[field] is None:
                issue(field, "missing")
            elif not valid_ip(ips[field]):
                ips[field] = None
                issue(field, "invalid")

        ports = {}
        for field, key in (("src_port", "srcport"), ("dst_port", "dstport")):
            ports[field] = None
            if key in pairs:
                if pairs[key].isdigit():
                    ports[field] = int(pairs[key])
                else:
                    issue(field, "invalid")

        extra = {
            "protocol": PROTOCOLS.get(pairs.get("proto"), pairs.get("proto")),
            "bytes_sent": pairs.get("sentbyte"),
            "bytes_received": pairs.get("rcvdbyte"),
            "device": pairs.get("devname"),
            "policy_id": pairs.get("policyid"),
            "fortigate_action": pairs["action"],
        }

        events.append(Event(
            event_id=make_event_id(SOURCE_TYPE, line_number),
            source_type=SOURCE_TYPE,
            source_file=path.name,
            source_record_id=line_number,
            raw_record=line,
            timestamp_utc=timestamp,
            event_category=CATEGORY_BY_SOURCE[SOURCE_TYPE],
            event_action=ACTIONS[pairs["action"]],
            src_ip=ips["src_ip"],
            dst_ip=ips["dst_ip"],
            src_port=ports["src_port"],
            dst_port=ports["dst_port"],
            extra=json.dumps(extra),
        ))

    return events, issues
