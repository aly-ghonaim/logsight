"""Tests for the correlation rules (data dictionary sections 6, 7 and 8)."""
from dataclasses import replace

from logsight.rules import rule_brute_force, rule_denied_then_login, run_rules
from logsight.schema import EventAction
from tests.fixtures import (
    FAIL,
    OK,
    brute_force_then_success,
    denied_then_login,
    failures_outside_window,
    firewall_event,
    ssh_event,
)

IP = "192.0.2.45"
DENIED = EventAction.DENIED


def failures(count, user="deploy", ip=IP):
    """`count` failures, one per second from 14:00:00, on lines 1 to `count`."""
    events = []
    for i in range(count):
        events.append(ssh_event(i + 1, f"14:00:{i:02d}", FAIL, user, ip))
    return events


# ---------- R1: brute force then success ----------

def test_r1_fires_once_and_lists_all_six_events():
    events = brute_force_then_success()
    alerts = rule_brute_force(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R1"
    assert alerts[0].detection_time == "2026-11-24T14:22:30Z"
    assert alerts[0].matched_event_ids == tuple(e.event_id for e in events)


def test_r1_ignores_failures_outside_window():
    assert rule_brute_force(failures_outside_window()) == []


def test_r1_needs_n_failures():
    assert rule_brute_force(failures(4) + [ssh_event(9, "14:01:00", OK, "deploy", IP)]) == []


def test_r1_does_not_fire_without_a_success():
    assert rule_brute_force(failures(8)) == []


def test_r1_window_edge_is_included_but_one_second_later_is_not():
    # The first of the 5 failures is at 14:00:00, so 14:05:00 is exactly 300 s later.
    on_edge = failures(5) + [ssh_event(9, "14:05:00", OK, "deploy", IP)]
    past_edge = failures(5) + [ssh_event(9, "14:05:01", OK, "deploy", IP)]
    assert len(rule_brute_force(on_edge)) == 1
    assert rule_brute_force(past_edge) == []


def test_r1_usernames_are_case_insensitive():
    events = failures(5, user="Deploy") + [ssh_event(9, "14:01:00", OK, "dEPLOY", IP)]
    assert len(rule_brute_force(events)) == 1


def test_r1_does_not_mix_users_or_ips():
    other_user = failures(5, user="alice") + [ssh_event(9, "14:01:00", OK, "deploy", IP)]
    other_ip = failures(5, ip="192.0.2.99") + [ssh_event(9, "14:01:00", OK, "deploy", IP)]
    assert rule_brute_force(other_user) == []
    assert rule_brute_force(other_ip) == []


def test_r1_counts_password_failures_only():
    events = failures(4) + [
        ssh_event(5, "14:00:30", FAIL, "deploy", IP, method="publickey"),
        ssh_event(9, "14:01:00", OK, "deploy", IP),
    ]
    assert rule_brute_force(events) == []


def test_r1_same_second_uses_line_order():
    # Syslog has one-second resolution, so the line number decides what came first.
    before = [ssh_event(i, "14:00:00", FAIL, "deploy", IP) for i in range(1, 6)]
    after = [ssh_event(i, "14:00:00", FAIL, "deploy", IP) for i in range(7, 12)]
    success = ssh_event(6, "14:00:00", OK, "deploy", IP)
    assert len(rule_brute_force(before + [success])) == 1
    assert rule_brute_force([success] + after) == []


def test_r1_input_order_does_not_matter():
    events = brute_force_then_success()
    assert rule_brute_force(list(reversed(events))) == rule_brute_force(events)


def test_r1_parameters_can_be_changed():
    events = failures(3) + [ssh_event(9, "14:01:00", OK, "deploy", IP)]
    assert len(rule_brute_force(events, n=3)) == 1
    assert rule_brute_force(events, n=3, window_s=30) == []


def test_r1_skips_incomplete_events():
    events = brute_force_then_success()
    events[0] = replace(events[0], timestamp_utc=None)
    assert rule_brute_force(events) == []


# ---------- R2: denied then login ----------

def test_r2_fires_once_and_lists_both_events():
    alerts = rule_denied_then_login(denied_then_login())
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R2"
    assert alerts[0].matched_event_ids == ("firewall:2", "ssh_auth:1")


def test_r2_denial_must_come_before_the_login():
    success = ssh_event(1, "14:20:00", OK, "deploy", IP)
    assert rule_denied_then_login([success, firewall_event(2, "14:20:30", DENIED, IP)]) == []
    # Two files share no line order, so a same-second denial is not known to be first.
    assert rule_denied_then_login([success, firewall_event(2, "14:20:00", DENIED, IP)]) == []


def test_r2_window_edge_is_included_but_one_second_later_is_not():
    denial = firewall_event(2, "14:00:00", DENIED, IP)
    assert len(rule_denied_then_login([denial, ssh_event(1, "14:10:00", OK, "deploy", IP)])) == 1
    assert rule_denied_then_login([denial, ssh_event(1, "14:10:01", OK, "deploy", IP)]) == []


def test_r2_needs_a_denial_from_the_same_ip():
    success = ssh_event(1, "14:22:30", OK, "deploy", IP)
    allowed = firewall_event(2, "14:20:30", EventAction.ALLOWED, IP)
    other_ip = firewall_event(3, "14:20:30", DENIED, "192.0.2.99")
    assert rule_denied_then_login([success, allowed, other_ip]) == []


def test_r2_any_destination_port_counts():
    events = [firewall_event(2, "14:20:30", DENIED, IP, dst_port=443),
              ssh_event(1, "14:22:30", OK, "deploy", IP)]
    assert len(rule_denied_then_login(events)) == 1


def test_r2_skips_incomplete_events():
    denial, success = denied_then_login()
    assert rule_denied_then_login([replace(denial, dst_ip=None), success]) == []
    assert rule_denied_then_login([denial, replace(success, username=None)]) == []


# ---------- Severity (section 8) ----------

def test_r1_severity_points_bands_and_cap():
    expected = {5: (40, "medium"), 6: (45, "medium"), 9: (60, "high"), 12: (60, "high")}
    for count, (score, band) in expected.items():
        alert = rule_brute_force(failures(count) + [ssh_event(99, "14:01:00", OK, "deploy", IP)])[0]
        assert (alert.severity_score, alert.severity) == (score, band)


def test_r2_severity_points_bands_and_cap():
    expected = {1: (30, "low"), 3: (40, "medium"), 4: (45, "medium"), 8: (45, "medium")}
    for count, (score, band) in expected.items():
        events = [firewall_event(i + 1, f"14:00:{i:02d}", DENIED, IP) for i in range(count)]
        alert = rule_denied_then_login(events + [ssh_event(99, "14:01:00", OK, "deploy", IP)])[0]
        assert (alert.severity_score, alert.severity) == (score, band)


# ---------- run_rules ----------

def test_run_rules_adds_bonus_when_both_rules_share_a_success():
    denial = firewall_event(2, "14:20:30", DENIED, IP)
    alerts = run_rules(brute_force_then_success() + [denial])
    assert [(a.rule_id, a.severity_score, a.severity) for a in alerts] == [
        ("R1", 60, "high"),
        ("R2", 50, "medium"),
    ]


def test_run_rules_gives_no_bonus_for_different_successes():
    denial = firewall_event(2, "15:00:00", DENIED, "192.0.2.99")
    login = ssh_event(20, "15:01:00", OK, "alice", "192.0.2.99")
    alerts = run_rules(brute_force_then_success() + [denial, login])
    assert [(a.rule_id, a.severity_score) for a in alerts] == [("R1", 40), ("R2", 30)]


def test_run_rules_with_no_events():
    assert run_rules([]) == []


def test_alert_ids_are_unique_and_repeatable():
    events = brute_force_then_success() + [firewall_event(2, "14:20:30", DENIED, IP)]
    ids = [a.alert_id for a in run_rules(events)]
    assert len(set(ids)) == 2
    assert ids == [a.alert_id for a in run_rules(events)]


def test_reasons_name_the_evidence_and_ask_for_review():
    events = brute_force_then_success() + [firewall_event(2, "14:20:30", DENIED, IP)]
    r1, r2 = run_rules(events)
    assert r1.reason.startswith(
        "5 failed password logins for 'deploy' from 192.0.2.45 within 5 minutes")
    assert r2.reason.startswith("1 firewall denial from 192.0.2.45 within 10 minutes")
    for alert in (r1, r2):
        assert "14:22:30Z" in alert.reason
        assert alert.reason.endswith("indicator requiring analyst review.")


def test_severity_bands_include_critical():
    from logsight.rules import severity_band
    assert [severity_band(s) for s in (39, 40, 59, 60, 79, 80, 100)] == [
        "low", "medium", "medium", "high", "high", "critical", "critical"]


# ---------- Evidence (brief test 5) and the two edge-case decisions (section 7) ----------

def test_every_matched_event_exists_in_the_event_list(tmp_path):
    from logsight.evaluation import load_dataset
    from logsight.generators.generate import generate
    events, _ = load_dataset(generate(1, tmp_path))
    known_ids = {event.event_id for event in events}
    alerts = run_rules(events)
    assert {alert.rule_id for alert in alerts} == {"R1", "R2"}
    for alert in alerts:
        assert len(alert.matched_event_ids) >= 2  # a cause and the login
        for event_id in alert.matched_event_ids:
            assert event_id in known_ids


def test_r1_two_logins_after_one_brute_force_give_two_alerts():
    first = ssh_event(8, "14:01:00", OK, "deploy", IP)
    second = ssh_event(9, "14:02:00", OK, "deploy", IP)
    alerts = rule_brute_force(failures(5) + [first, second])
    assert [alert.alert_id for alert in alerts] == ["R1:ssh_auth:8", "R1:ssh_auth:9"]
    # Same five failures, but each alert ends with its own login.
    assert alerts[0].matched_event_ids[:-1] == alerts[1].matched_event_ids[:-1]


def test_r1_second_login_outside_the_window_gives_no_second_alert():
    first = ssh_event(8, "14:01:00", OK, "deploy", IP)
    late = ssh_event(9, "14:05:01", OK, "deploy", IP)
    assert len(rule_brute_force(failures(5) + [first, late])) == 1
