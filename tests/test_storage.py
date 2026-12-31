"""Storage tests: what is saved comes back the same (data dictionary sections 2, 5, 6)."""
from pathlib import Path

from logsight import storage
from logsight.ingestion.firewall_loader import load_firewall
from logsight.ingestion.ssh_loader import load_ssh
from logsight.schema import Alert

SAMPLES = Path(__file__).parent.parent / "data" / "samples"


def load_both():
    ssh_events, ssh_issues = load_ssh(SAMPLES / "ssh_sample.log")
    fw_events, fw_issues = load_firewall(SAMPLES / "firewall_sample.csv")
    return ssh_events + fw_events, ssh_issues + fw_issues


def test_events_round_trip(tmp_path):
    events, issues = load_both()
    db = tmp_path / "t.db"
    storage.save(db, events, issues)
    loaded = storage.load_events(db)
    assert sorted(loaded, key=lambda e: e.event_id) == sorted(events, key=lambda e: e.event_id)
    assert loaded[-1].timestamp_utc is None  # nulls last


def test_saving_twice_does_not_duplicate(tmp_path):
    events, issues = load_both()
    db = tmp_path / "t.db"
    storage.save(db, events, issues)
    storage.save(db, events, issues)
    assert len(storage.load_events(db)) == len(events)
    assert storage.quality_summary(db)["lines_skipped"] == 2


def test_sql_injection_text_is_stored_as_data(tmp_path):
    log = tmp_path / "evil.log"
    log.write_text("Nov 24 14:22:01 web sshd[1]: Failed password for x');DROP/**/TABLE/**/events;-- "
                   "from 192.0.2.1 port 2 ssh2\n")
    events, issues = load_ssh(log)
    db = tmp_path / "t.db"
    storage.save(db, events, issues)
    assert storage.load_events(db)[0].username == "x');DROP/**/TABLE/**/events;--"


def test_quality_summary_reports_bad_lines(tmp_path):
    events, issues = load_both()
    db = tmp_path / "t.db"
    storage.save(db, events, issues)
    summary = storage.quality_summary(db)
    assert summary["events_created"] == 13       # 9 SSH + 4 firewall
    assert summary["lines_skipped"] == 2         # Connection closed + dropped
    assert summary["lines_read"] == 15
    assert summary["issues"]["src_ip invalid"] == 1
    assert summary["issues"]["timestamp_utc invalid"] == 1
    assert summary["issues"]["line unrecognised"] == 1
    assert summary["issues"]["event_action unrecognised"] == 1
    assert "firewall records have no host" in summary["visibility_limits"]


def test_alerts_round_trip(tmp_path):
    db = tmp_path / "t.db"
    alert = Alert("R1-ssh_auth:8", "R1", "medium", 40, "2026-11-24T14:22:30Z",
                  "reason text", ("ssh_auth:8", "ssh_auth:3", "ssh_auth:4"))
    storage.save_alerts(db, [alert])
    storage.save_alerts(db, [alert])  # saving again does not duplicate
    assert storage.load_alerts(db) == [alert]


def test_sql_is_never_built_with_string_formatting():
    # Our rule: every SQL statement is fixed text; values only go in through "?".
    # Read storage.py itself and fail if an f-string or % formatting holds SQL.
    source = (Path(__file__).parent.parent / "logsight" / "storage.py").read_text(encoding="utf-8")
    for line_number, line in enumerate(source.splitlines(), start=1):
        upper = line.upper()
        has_sql = False
        for keyword in ("SELECT ", "INSERT ", "DELETE ", "UPDATE ", "CREATE "):
            if keyword in upper:
                has_sql = True
        if has_sql:
            assert 'f"' not in line and "f'" not in line, f"line {line_number}: SQL in an f-string"
            assert '" %' not in line and "' %" not in line, f"line {line_number}: SQL with % formatting"


def make_events(count: int) -> list:
    """count synthetic SSH events, one per second, RFC 5737 addresses only."""
    from logsight.schema import Event, EventAction
    events = []
    for number in range(1, count + 1):
        events.append(Event(
            event_id=f"ssh_auth:{number}", source_type="ssh_auth", source_file="big.log",
            source_record_id=number, raw_record=f"synthetic line {number}",
            timestamp_utc=f"2026-11-24T{number // 3600 % 24:02d}:{number // 60 % 60:02d}:{number % 60:02d}Z",
            event_category="authentication", event_action=EventAction.LOGIN_FAILED,
            username=f"user{number % 50}", src_ip=f"192.0.2.{number % 250 + 1}",
            src_port=40000 + number % 20000, host="web", auth_method="password",
            extra='{"pid": 1, "invalid_user": false}'))
    return events


def test_saving_50k_events_takes_a_few_seconds(tmp_path):
    import time
    events = make_events(50_000)
    db = tmp_path / "big.db"
    start = time.perf_counter()
    storage.save(db, events, [])
    seconds = time.perf_counter() - start
    assert seconds < 5, f"saving 50,000 events took {seconds:.1f} s"
    assert storage.quality_summary(db)["events_created"] == 50_000
