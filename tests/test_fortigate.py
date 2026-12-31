"""FortiGate loader tests (data dictionary section 3, Source C). All lines are hand-written."""
from pathlib import Path

from logsight.ingestion.firewall_loader import load_firewall
from logsight.ingestion.fortigate_loader import fortigate_time, load_fortigate, read_pairs
from logsight.ingestion.ssh_loader import load_ssh
from logsight.rules import run_rules
from logsight.schema import EventAction

SAMPLES = Path(__file__).parent.parent / "data" / "samples"
SAMPLE = SAMPLES / "fortigate_sample.log"
GOOD = ('eventtime=1795530030 logid="0000000013" type="traffic" srcip=192.0.2.45 srcport=51230 '
        'dstip=203.0.113.10 dstport=22 proto=6 action="deny"')


def load_text(tmp_path, text):
    log = tmp_path / "fgt.log"
    log.write_text(text + "\n", encoding="utf-8")
    return load_fortigate(log)


def test_sample_gives_4_events_and_flags_the_rest():
    events, issues = load_fortigate(SAMPLE)
    assert [e.event_id for e in events] == ["firewall:1", "firewall:2", "firewall:3", "firewall:5"]
    assert [(i.source_record_id, i.field, i.problem) for i in issues] == [
        (4, "event_action", "unrecognised"),  # ip-conn is not a policy decision
        (5, "timestamp_utc", "missing"),      # local time with no time zone
        (6, "line", "unrecognised"),          # an admin login, not a connection
    ]


def test_fields_are_mapped():
    denied = load_fortigate(SAMPLE)[0][0]
    assert denied.event_action == EventAction.DENIED
    assert denied.timestamp_utc == "2026-11-24T14:20:30Z"  # the firewall's clock said 16:20:30
    assert (denied.src_ip, denied.src_port) == ("192.0.2.45", 51230)
    assert (denied.dst_ip, denied.dst_port) == ("203.0.113.10", 22)
    assert '"protocol": "tcp"' in denied.extra
    assert denied.raw_record == SAMPLE.read_text(encoding="utf-8").splitlines()[0]


def test_time_is_the_same_from_every_form():
    expected = "2026-11-24T14:20:30Z"
    assert fortigate_time({"eventtime": "1795530030"}) == expected
    assert fortigate_time({"eventtime": "1795530030123456789"}) == expected
    assert fortigate_time({"date": "2026-11-24", "time": "16:20:30", "tz": "+0200"}) == expected
    assert fortigate_time({"date": "2026-11-24", "time": "16:20:30"}) is None


def test_actions():
    from logsight.ingestion.fortigate_loader import ACTIONS
    denied = [name for name, action in ACTIONS.items() if action == EventAction.DENIED]
    assert denied == ["deny"]


def test_text_inside_quotes_cannot_change_a_field():
    # An attacker can put text in some fields. It must not become a second "action".
    pairs = read_pairs('user="x action=accept" action="deny"')
    assert pairs == {"user": "x action=accept", "action": "deny"}


def test_bad_fields_are_flagged_and_stored_as_null(tmp_path):
    events, issues = load_text(tmp_path, GOOD.replace("192.0.2.45", "999.1.1.1").replace("dstport=22", "dstport=ssh"))
    assert events[0].src_ip is None and events[0].dst_port is None
    assert not events[0].is_complete()
    assert [(i.field, i.problem) for i in issues] == [("src_ip", "invalid"), ("dst_port", "invalid")]


def test_missing_action_gives_no_event(tmp_path):
    events, issues = load_text(tmp_path, GOOD.replace(' action="deny"', ""))
    assert events == []
    assert [(i.field, i.problem) for i in issues] == [("event_action", "missing")]


def test_syslog_prefix_and_commas(tmp_path):
    events, issues = load_text(tmp_path, "<189>" + GOOD.replace('"', "").replace(" ", ","))
    assert len(events) == 1 and issues == []
    assert events[0].src_ip == "192.0.2.45"


def test_load_firewall_picks_the_right_format():
    assert load_firewall(SAMPLE) == load_fortigate(SAMPLE)
    assert load_firewall(SAMPLES / "firewall_sample.csv")[0][0].source_file == "firewall_sample.csv"


def test_rules_work_on_fortigate_events():
    ssh_events, _ = load_ssh(SAMPLES / "ssh_sample.log")
    firewall_events, _ = load_firewall(SAMPLE)
    alerts = run_rules(ssh_events + firewall_events)
    assert [(a.rule_id, a.severity_score) for a in alerts] == [("R1", 60), ("R2", 50)]
    assert alerts[1].matched_event_ids == ("firewall:1", "ssh_auth:8")
