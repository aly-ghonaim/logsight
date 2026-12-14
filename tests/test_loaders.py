"""Loader tests against the sample files (data dictionary sections 3 to 5)."""
import re
from pathlib import Path

from logsight.ingestion.firewall_loader import load_firewall
from logsight.ingestion.ssh_loader import load_ssh
from logsight.schema import EventAction

SAMPLES = Path(__file__).parent.parent / "data" / "samples"
ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def test_ssh_sample_gives_9_events_and_skips_connection_closed():
    events, issues = load_ssh(SAMPLES / "ssh_sample.log")
    assert len(events) == 9
    skipped = [i for i in issues if i.problem == "unrecognised"]
    assert len(skipped) == 1
    assert skipped[0].source_record_id == 10  # the "Connection closed" line
    assert skipped[0].field == "line"


def test_ssh_invalid_ip_is_an_event_and_an_issue():
    events, issues = load_ssh(SAMPLES / "ssh_sample.log")
    bob = [e for e in events if e.username == "bob"][0]
    assert bob.src_ip is None
    assert not bob.is_complete()  # so the rules will skip it
    assert ("src_ip", "invalid", 9) in [(i.field, i.problem, i.source_record_id) for i in issues]


def test_ssh_fields_are_mapped():
    events, _ = load_ssh(SAMPLES / "ssh_sample.log")
    admin = events[1]
    assert admin.event_id == "ssh_auth:2"
    assert admin.timestamp_utc == "2026-11-24T14:22:01Z"
    assert admin.username == "admin"
    assert admin.event_action == EventAction.LOGIN_FAILED
    assert admin.auth_method == "password"
    assert admin.src_ip == "192.0.2.45"
    assert admin.src_port == 51234
    assert admin.host == "webserver"
    assert '"invalid_user": true' in admin.extra
    assert events[0].auth_method == "publickey"
    assert events[0].event_action == EventAction.LOGIN_SUCCESS
    for event in events:
        assert ISO_UTC.match(event.timestamp_utc)
        assert event.event_id == f"ssh_auth:{event.source_record_id}"


def test_ssh_space_padded_day(tmp_path):
    log = tmp_path / "padded.log"
    log.write_text("Nov  4 09:05:01 web sshd[1]: Failed password for deploy from 192.0.2.1 port 2 ssh2\n")
    events, issues = load_ssh(log)
    assert events[0].timestamp_utc == "2026-11-04T09:05:01Z"
    assert issues == []


def test_firewall_sample_flags_bad_time_and_dropped():
    events, issues = load_firewall(SAMPLES / "firewall_sample.csv")
    found = [(i.source_record_id, i.field, i.problem) for i in issues]
    assert (5, "timestamp_utc", "invalid") in found      # not-a-time
    assert (6, "event_action", "unrecognised") in found  # dropped
    assert len(events) == 4  # dropped line gives no event
    assert events[0].event_id == "firewall:2"  # header is line 1
    assert events[0].event_action == EventAction.DENIED
    assert events[0].dst_port == 22
    assert events[0].host is None
    bad_time = [e for e in events if e.source_record_id == 5][0]
    assert bad_time.timestamp_utc is None
    assert not bad_time.is_complete()


def test_firewall_handles_byte_order_mark(tmp_path):
    csv_file = tmp_path / "bom.csv"
    csv_file.write_text("timestamp,src_ip,dst_ip,dst_port,protocol,action,bytes_sent,bytes_received\n"
                        "2026-11-24T14:20:30Z,192.0.2.45,203.0.113.10,22,tcp,denied,0,0\n",
                        encoding="utf-8-sig")
    events, issues = load_firewall(csv_file)
    assert events[0].timestamp_utc == "2026-11-24T14:20:30Z"
    assert issues == []
