"""CLI tests. The loaders, storage and rules are replaced with fakes, so these tests
check only the CLI's own job: wiring the steps together and printing the report.
"""
import pytest

from logsight import cli
from logsight.schema import Alert, IngestIssue
from tests.fixtures import brute_force_then_success


def make_alert(matched_event_ids: tuple[str, ...]) -> Alert:
    return Alert(
        alert_id="R1-ssh_auth:6",
        rule_id="R1",
        severity="medium",
        severity_score=40,
        detection_time="2026-11-24T14:22:30Z",
        reason="5 failed password logins for 'deploy' from 192.0.2.45 within 5 minutes.",
        matched_event_ids=matched_event_ids,
    )


@pytest.fixture
def fake_pipeline(monkeypatch):
    """Replace every module the CLI calls, and record what the CLI passed to them."""
    events = brute_force_then_success()
    issue = IngestIssue("firewall", "fw.csv", 4, "timestamp_utc", "invalid")
    calls = {}

    monkeypatch.setattr(cli, "load_ssh", lambda path: (events, []))
    monkeypatch.setattr(cli, "load_firewall", lambda path: ([], [issue]))
    monkeypatch.setattr(cli.storage, "save", lambda db, ev, iss: calls.update(saved=(ev, iss)))
    monkeypatch.setattr(cli.storage, "save_alerts", lambda db, al: calls.update(alerts=al))
    monkeypatch.setattr(cli.storage, "quality_summary", lambda db: {"lines_skipped": 1})
    monkeypatch.setattr(cli, "run_rules", lambda ev: [make_alert(("ssh_auth:1", "ssh_auth:6"))])
    return events, issue, calls


def test_run_stores_events_issues_and_alerts(fake_pipeline, tmp_path):
    events, issue, calls = fake_pipeline
    ssh = tmp_path / "a.log"
    fw = tmp_path / "b.csv"
    ssh.write_text("")
    fw.write_text("")

    cli.run(ssh, fw, tmp_path / "out.db")

    assert calls["saved"] == (events, [issue])
    assert len(calls["alerts"]) == 1


def test_report_shows_summary_reason_and_raw_records(fake_pipeline, tmp_path):
    ssh = tmp_path / "a.log"
    fw = tmp_path / "b.csv"
    ssh.write_text("")
    fw.write_text("")

    report = cli.run(ssh, fw, tmp_path / "out.db")

    assert "lines_skipped: 1" in report
    assert "5 failed password logins for 'deploy'" in report
    assert "indicator requiring analyst review" in report
    # Brief test 5: the alert shows its original supporting records.
    assert "fixture line 1" in report
    assert "fixture line 6" in report


def test_report_flags_an_unknown_event_id():
    alert = make_alert(("ssh_auth:999",))
    report = cli.format_report({}, [alert], [])
    assert "ssh_auth:999: (record not found)" in report


def test_missing_input_file_exits_with_a_clear_message(tmp_path, capsys):
    with pytest.raises(SystemExit):
        cli.main(["run", "--ssh", str(tmp_path / "nope.log"),
                  "--firewall", str(tmp_path / "nope.csv"), "--db", str(tmp_path / "x.db")])
    assert "file not found" in capsys.readouterr().err
