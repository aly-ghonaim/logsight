"""Tests for the dashboard.

The storage functions are faked, so these run before Member 2's storage.py exists.
"""
import dataclasses
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from logsight import export, storage
from logsight.dashboard import app
from logsight.schema import Alert, EventAction
from tests.fixtures import brute_force_then_success, firewall_event, ssh_event

APP_FILE = str(Path(__file__).resolve().parents[1] / "logsight" / "dashboard" / "app.py")


def sample_events():
    events = brute_force_then_success()  # ssh_auth:1 to 6, 'deploy' from 192.0.2.45
    events.append(firewall_event(2, "14:20:30", EventAction.DENIED, "192.0.2.45"))
    events.append(firewall_event(7, "14:30:00", EventAction.DENIED, "192.0.2.99"))
    events.append(ssh_event(9, "14:31:00", EventAction.LOGIN_SUCCESS, "carol", "192.0.2.99"))
    return events


def make_alert(alert_id, rule_id, severity, score, event_ids):
    return Alert(alert_id=alert_id, rule_id=rule_id, severity=severity, severity_score=score,
                 detection_time="2026-11-24T14:22:30Z", reason=f"reason of {alert_id}",
                 matched_event_ids=tuple(event_ids))


def sample_alerts():
    return [
        make_alert("alert-low", "R2", "low", 30, ["firewall:7", "ssh_auth:9"]),
        make_alert("alert-high", "R1", "high", 60, [f"ssh_auth:{i}" for i in range(1, 7)]),
        make_alert("alert-mid", "R2", "medium", 50, ["ssh_auth:6", "firewall:2"]),
    ]


def ids(alerts):
    return [alert.alert_id for alert in alerts]


def shown(alerts, severities=("high", "medium", "low"), rules=("R1", "R2"), text=""):
    lookup = app.events_by_id(sample_events())
    return ids(app.filter_alerts(alerts, lookup, severities, rules, text))


# ---- data shaping ------------------------------------------------------------

def test_evidence_is_listed_oldest_first():
    lookup = app.events_by_id(sample_events())
    records = app.evidence(sample_alerts()[2], lookup)
    assert [e.event_id for e in records] == ["firewall:2", "ssh_auth:6"]


def test_alerts_are_listed_most_severe_first():
    assert shown(sample_alerts()) == ["alert-high", "alert-mid", "alert-low"]


def test_filter_by_severity_and_rule():
    assert shown(sample_alerts(), severities=["high"]) == ["alert-high"]
    assert shown(sample_alerts(), rules=["R2"]) == ["alert-mid", "alert-low"]
    assert shown(sample_alerts(), severities=[]) == []


def test_search_covers_the_evidence_and_ignores_case():
    assert shown(sample_alerts(), text="192.0.2.99") == ["alert-low"]
    assert shown(sample_alerts(), text="DEPLOY") == ["alert-high", "alert-mid"]
    assert shown(sample_alerts(), text="  carol ") == ["alert-low"]
    assert shown(sample_alerts(), text="nothing like this") == []


def test_alert_table_names_user_ip_and_evidence_count():
    lookup = app.events_by_id(sample_events())
    row = app.alert_rows([sample_alerts()[2]], lookup)[0]
    assert (row["username"], row["source IP"], row["records"]) == ("deploy", "192.0.2.45", 2)
    assert row["label"] == "indicator requiring analyst review"


def test_severity_counts():
    assert app.severity_counts(sample_alerts()) == {"critical": 0, "high": 1, "medium": 1, "low": 1}


def test_volume_counts_per_minute_and_keeps_quiet_minutes():
    table = app.volume_table(sample_events(), "minute")
    assert str(table.index[0]) == "2026-11-24 14:20:00"  # UTC clock time, no timezone
    assert table.index.tz is None
    assert len(table) == 12  # 14:20 to 14:31, including minutes with nothing
    assert table.loc["2026-11-24 14:21:00"].sum() == 0
    assert table.loc["2026-11-24 14:22:00", "ssh_auth"] == 6
    assert table.to_numpy().sum() == len(sample_events())


def test_volume_skips_events_without_a_timestamp():
    broken = ssh_event(1, "10:00:00", EventAction.LOGIN_FAILED, "x", "192.0.2.1")
    broken = dataclasses.replace(broken, timestamp_utc=None)
    assert app.volume_table([broken], "hour").empty
    assert app.default_bucket([broken]) == "hour"


def test_default_bucket_follows_the_time_span():
    assert app.default_bucket(sample_events()) == "minute"
    later = ssh_event(10, "23:00:00", EventAction.LOGIN_SUCCESS, "carol", "192.0.2.99")
    assert app.default_bucket(sample_events() + [later]) == "hour"


def test_clicked_row_or_else_the_first():
    assert app.selected_index([], 3) == 0
    assert app.selected_index([2], 3) == 2
    assert app.selected_index([2], 1) == 0  # the filters shrank the table


# ---- the running page -------------------------------------------------------

@pytest.fixture
def database(tmp_path, monkeypatch):
    path = tmp_path / "out.db"
    path.touch()
    monkeypatch.setattr(storage, "load_events", lambda db: sample_events())
    monkeypatch.setattr(storage, "load_alerts", lambda db: sample_alerts())
    monkeypatch.setattr(storage, "quality_summary",
                        lambda db: {"lines_read": 10, "issues": {"src_ip invalid": 1}})
    return path


def open_page(database_path):
    page = AppTest.from_file(APP_FILE, default_timeout=30).run()
    page.text_input(key="db").set_value(str(database_path)).run()
    assert not page.exception
    return page


def test_every_alert_shows_its_supporting_records(database):
    """Brief test 5. Searching for one alert leaves it selected."""
    page = open_page(database)
    lookup = app.events_by_id(sample_events())
    for alert in sample_alerts():
        page.text_input(key="search").set_value(alert.alert_id).run()
        raw_lines = page.code[0].value.splitlines()
        assert raw_lines == [e.raw_record for e in app.evidence(alert, lookup)]


def test_page_says_alerts_need_review(database):
    page = open_page(database)
    assert "analyst review" in page.caption[0].value
    assert "analyst review" in page.info[0].value


def test_missing_database_is_explained_and_not_created(tmp_path):
    path = tmp_path / "nothing.db"
    page = open_page(path)
    assert "No database" in page.info[0].value
    assert not path.exists()


def test_unfinished_storage_gives_a_warning_not_a_crash(tmp_path, monkeypatch):
    def unfinished(db):
        raise NotImplementedError("Member 2")

    monkeypatch.setattr(storage, "load_events", unfinished)
    path = tmp_path / "out.db"
    path.touch()
    page = open_page(path)
    assert "storage.py" in page.warning[0].value


def test_export_button_appears_once_the_exporter_works(database, monkeypatch):
    def unfinished(alerts, events, path):
        raise NotImplementedError("Member 3")

    monkeypatch.setattr(export, "export_alerts_csv", unfinished)
    page = open_page(database)
    assert len(page.get("download_button")) == 0

    monkeypatch.setattr(export, "export_alerts_csv",
                        lambda alerts, events, path: path.write_text("alert_id\n"))
    page.run()
    assert len(page.get("download_button")) == 1


def test_each_severity_has_its_own_colour():
    styles = [app.severity_style(level) for level in app.SEVERITIES]
    assert all(style.startswith("background-color: #") for style in styles)
    assert app.SEVERITIES == ["critical", "high", "medium", "low"]
    assert len(set(styles)) == 4  # no two severities share a colour
    assert app.severity_style("unknown") == ""
