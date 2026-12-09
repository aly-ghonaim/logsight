"""Hand-built events so rules and evaluation can be tested before the loaders exist.

Each scenario mirrors data/samples/ and the data dictionary rules.
"""
from logsight.schema import CATEGORY_BY_SOURCE, Event, EventAction, make_event_id


def ssh_event(record_id: int, time: str, action: EventAction, user: str, ip: str,
              method: str = "password") -> Event:
    return Event(
        event_id=make_event_id("ssh_auth", record_id),
        source_type="ssh_auth",
        source_file="fixture.log",
        source_record_id=record_id,
        raw_record=f"fixture line {record_id}",
        timestamp_utc=f"2026-11-24T{time}Z",
        event_category=CATEGORY_BY_SOURCE["ssh_auth"],
        event_action=action,
        username=user,
        src_ip=ip,
        host="webserver",
        auth_method=method,
    )


def firewall_event(record_id: int, time: str, action: EventAction, ip: str, dst_port: int = 22) -> Event:
    return Event(
        event_id=make_event_id("firewall", record_id),
        source_type="firewall",
        source_file="fixture.csv",
        source_record_id=record_id,
        raw_record=f"fixture row {record_id}",
        timestamp_utc=f"2026-11-24T{time}Z",
        event_category=CATEGORY_BY_SOURCE["firewall"],
        event_action=action,
        src_ip=ip,
        dst_ip="203.0.113.10",
        dst_port=dst_port,
    )


FAIL = EventAction.LOGIN_FAILED
OK = EventAction.LOGIN_SUCCESS


def brute_force_then_success() -> list[Event]:
    """5 failures for 'deploy' within 20 s, then success: R1 must fire."""
    times = ["14:22:05", "14:22:09", "14:22:13", "14:22:17", "14:22:21"]
    events = [ssh_event(i + 1, t, FAIL, "deploy", "192.0.2.45") for i, t in enumerate(times)]
    events.append(ssh_event(6, "14:22:30", OK, "deploy", "192.0.2.45"))
    return events


def failures_outside_window() -> list[Event]:
    """5 failures, then success 10 minutes later: R1 must NOT fire (window is 300 s)."""
    times = ["10:00:00", "10:00:05", "10:00:10", "10:00:15", "10:00:20"]
    events = [ssh_event(i + 1, t, FAIL, "backup", "192.0.2.77") for i, t in enumerate(times)]
    events.append(ssh_event(6, "10:10:20", OK, "backup", "192.0.2.77"))
    return events


def denied_then_login() -> list[Event]:
    """Firewall denial 2 minutes before a successful login: R2 must fire."""
    return [
        firewall_event(2, "14:20:30", EventAction.DENIED, "192.0.2.45"),
        ssh_event(1, "14:22:30", OK, "deploy", "192.0.2.45"),
    ]
