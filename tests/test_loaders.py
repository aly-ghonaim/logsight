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


# ---- Edge cases (MEMBER_PLANS.md, 15-20 Dec) ----

def test_empty_files_give_no_events_and_no_issues(tmp_path):
    ssh = tmp_path / "empty.log"
    fw = tmp_path / "empty.csv"
    ssh.write_text("")
    fw.write_text("")
    assert load_ssh(ssh) == ([], [])
    assert load_firewall(fw) == ([], [])


def test_firewall_header_only_gives_nothing(tmp_path):
    fw = tmp_path / "header.csv"
    fw.write_text("timestamp,src_ip,dst_ip,dst_port,protocol,action,bytes_sent,bytes_received\n")
    assert load_firewall(fw) == ([], [])


def test_firewall_missing_column_flags_every_row(tmp_path):
    # dst_ip column is gone: the event is still stored, flagged, and rules will skip it.
    fw = tmp_path / "no_dst.csv"
    fw.write_text("timestamp,src_ip,dst_port,protocol,action,bytes_sent,bytes_received\n"
                  "2026-11-24T14:20:30Z,192.0.2.45,22,tcp,denied,0,0\n"
                  "2026-11-24T14:21:00Z,198.51.100.12,22,tcp,allowed,1,1\n")
    events, issues = load_firewall(fw)
    assert len(events) == 2
    assert all(e.dst_ip is None and not e.is_complete() for e in events)
    assert [(i.source_record_id, i.field, i.problem) for i in issues] == [
        (2, "dst_ip", "missing"), (3, "dst_ip", "missing")]


def test_firewall_missing_action_column_skips_every_row(tmp_path):
    # Without "action" we cannot tell allowed from denied, so no event (section 4).
    fw = tmp_path / "no_action.csv"
    fw.write_text("timestamp,src_ip,dst_ip,dst_port\n"
                  "2026-11-24T14:20:30Z,192.0.2.45,203.0.113.10,22\n")
    events, issues = load_firewall(fw)
    assert events == []
    assert [(i.field, i.problem) for i in issues] == [("event_action", "missing")]


def test_firewall_short_row_flags_the_missing_values(tmp_path):
    fw = tmp_path / "short.csv"
    fw.write_text("timestamp,src_ip,dst_ip,dst_port,protocol,action,bytes_sent,bytes_received\n"
                  "2026-11-24T14:20:30Z,192.0.2.45\n")
    events, issues = load_firewall(fw)
    assert events == []  # the action value is missing too
    assert issues[0].field == "event_action"


def test_ssh_byte_order_mark(tmp_path):
    log = tmp_path / "bom.log"
    log.write_text("Nov 24 14:22:01 web sshd[1]: Failed password for deploy from 192.0.2.1 port 2 ssh2\n",
                   encoding="utf-8-sig")
    events, issues = load_ssh(log)
    assert events[0].timestamp_utc == "2026-11-24T14:22:01Z"
    assert events[0].raw_record.startswith("Nov")  # the BOM is not part of the record
    assert issues == []


def test_unusual_username_is_kept_exactly_as_logged(tmp_path):
    # Data dictionary section 2: username is stored exactly as logged, case preserved.
    # We do not "clean" it: the raw value is evidence, and rules compare lower-case.
    log = tmp_path / "names.log"
    log.write_text(
        "Nov 24 14:22:01 web sshd[1]: Failed password for invalid user Ad'min;-- from 192.0.2.1 port 2 ssh2\n"
        "Nov 24 14:22:02 web sshd[2]: Failed password for invalid user DEPLOY from 192.0.2.1 port 3 ssh2\n"
        "Nov 24 14:22:03 web sshd[3]: Failed password for invalid user r\u00f6ot from 192.0.2.1 port 4 ssh2\n",
        encoding="utf-8")
    events, issues = load_ssh(log)
    assert [e.username for e in events] == ["Ad'min;--", "DEPLOY", "r\u00f6ot"]
    assert all('"invalid_user": true' in e.extra for e in events)
    assert issues == []


def test_username_with_a_space_is_unrecognised(tmp_path):
    # An attacker can type a space in a user name. Our pattern does not accept one,
    # so the line becomes an issue and no event: a known limitation, but it is counted.
    log = tmp_path / "space.log"
    log.write_text("Nov 24 14:22:01 web sshd[1]: Failed password for bad name from 192.0.2.1 port 2 ssh2\n")
    events, issues = load_ssh(log)
    assert events == []
    assert [(i.field, i.problem) for i in issues] == [("line", "unrecognised")]


def test_ssh_newer_openssh_logs_as_sshd_session(tmp_path):
    # OpenSSH 9.8+ (Kali 2025 in the FortiGate lab) names the process sshd-session.
    log = tmp_path / "ssh.log"
    log.write_text(
        "Dec 31 15:15:42 kali sshd-session[5738]: Failed password for kali from 198.51.100.1 port 42975 ssh2\n"
        "Dec 31 15:16:01 kali sshd-session[5967]: Accepted password for kali from 198.51.100.1 port 54755 ssh2\n"
    )
    events, issues = load_ssh(log)
    assert [e.event_action for e in events] == [EventAction.LOGIN_FAILED, EventAction.LOGIN_SUCCESS]
    assert issues == []
