"""Tests for the CSV export (brief test 5: every alert shows its supporting records)."""
import csv
from dataclasses import replace

from logsight.export import COLUMNS, export_alerts_csv
from logsight.rules import run_rules
from logsight.schema import EventAction
from tests.fixtures import brute_force_then_success, firewall_event


def both_rules_events():
    """5 failures and 1 firewall denial before the same login: R1 and R2 both fire."""
    denial = firewall_event(2, "14:20:30", EventAction.DENIED, "192.0.2.45")
    return brute_force_then_success() + [denial]


def read_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_one_row_per_alert_and_matched_event(tmp_path):
    events = both_rules_events()
    alerts = run_rules(events)
    path = tmp_path / "alerts.csv"
    export_alerts_csv(alerts, events, path)

    expected = []
    for alert in alerts:
        for event_id in alert.matched_event_ids:
            expected.append((alert.alert_id, event_id))
    rows = read_rows(path)
    assert [(row["alert_id"], row["event_id"]) for row in rows] == expected
    assert len(rows) == 8  # R1: 5 failures + login. R2: 1 denial + login.


def test_row_holds_the_alert_and_its_original_record(tmp_path):
    events = both_rules_events()
    path = tmp_path / "alerts.csv"
    export_alerts_csv(run_rules(events), events, path)
    first = read_rows(path)[0]
    assert first["rule_id"] == "R1"
    assert first["severity"] == "high"
    assert first["severity_score"] == "60"
    assert first["reason"].endswith("indicator requiring analyst review.")
    assert first["event_action"] == "login_failed"  # not "EventAction.LOGIN_FAILED"
    assert first["source_file"] == "fixture.log"
    assert first["source_record_id"] == "1"
    assert first["raw_record"] == "fixture line 1"


def test_no_alerts_gives_only_the_header(tmp_path):
    path = tmp_path / "alerts.csv"
    export_alerts_csv([], [], path)
    assert path.read_text(encoding="utf-8").strip() == ",".join(COLUMNS)


def test_commas_quotes_and_accents_survive(tmp_path):
    events = brute_force_then_success()
    raw = 'user "r\u00f6ot", port 22'
    events[0] = replace(events[0], raw_record=raw)
    path = tmp_path / "alerts.csv"
    export_alerts_csv(run_rules(events), events, path)
    assert read_rows(path)[0]["raw_record"] == raw


def test_missing_record_is_shown_not_hidden(tmp_path):
    events = brute_force_then_success()
    alerts = run_rules(events)
    path = tmp_path / "alerts.csv"
    export_alerts_csv(alerts, events[1:], path)  # the first failure is gone
    rows = read_rows(path)
    assert len(rows) == 6
    assert rows[0]["event_id"] == "ssh_auth:1"
    assert rows[0]["raw_record"] == "(record not found)"


def test_a_username_cannot_become_a_spreadsheet_formula(tmp_path):
    # The attacker chooses the username. Excel runs a cell that starts with "=".
    events = []
    for event in brute_force_then_success():
        events.append(replace(event, username="=1+1"))
    path = tmp_path / "alerts.csv"
    export_alerts_csv(run_rules(events), events, path)
    assert read_rows(path)[0]["username"] == "'=1+1"
