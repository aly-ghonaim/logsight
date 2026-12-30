"""Correlation rules and severity. Owner: Member 3.

Definitions: docs/data_dictionary.md sections 6, 7 and 8.
Rules must skip events where event.is_complete() is False.

Every alert is an indicator requiring analyst review, never proof of compromise.
In each alert, matched_event_ids lists the evidence in time order and always ends
with the login_success that completed the pattern. run_rules relies on that.
"""
from dataclasses import replace
from datetime import datetime

from logsight.schema import Alert, Event, EventAction

# Severity points and bands (data dictionary section 8).
R1_BASE = 40
R1_EXTRA_CAP = 20
R2_BASE = 30
R2_EXTRA_CAP = 15
POINTS_PER_EXTRA_EVENT = 5
BOTH_RULES_BONUS = 20
MEDIUM_FROM = 40
HIGH_FROM = 60
CRITICAL_FROM = 80  # only R1 at full strength with R2 on the same login reaches this


def rule_brute_force(events: list[Event], n: int = 5, window_s: int = 300) -> list[Alert]:
    """R1: a login_success preceded by at least n password login_failed events for the
    same (username, src_ip) within a sliding window of window_s seconds ending at the
    success. Usernames are compared case-insensitively.
    """
    # Threat: an attacker guesses passwords for one account until one works. Failures
    # alone are common noise; failures followed by a success suggest a guess was right.
    failures_by_login = {}
    successes = []
    for event in sorted_complete_events(events):
        if event.event_action == EventAction.LOGIN_SUCCESS:
            successes.append(event)
        # Password only: a rejected SSH key is not somebody guessing a password.
        elif event.event_action == EventAction.LOGIN_FAILED and event.auth_method == "password":
            key = (event.username.lower(), event.src_ip)
            failures_by_login.setdefault(key, []).append(event)

    alerts = []
    for success in successes:
        key = (success.username.lower(), success.src_ip)
        matched = []
        for failure in failures_by_login.get(key, []):
            # Both events come from the SSH log, so when two share the same second
            # the line number tells us which one happened first.
            came_first = time_order(failure) < time_order(success)
            if came_first and seconds_between(failure, success) <= window_s:
                matched.append(failure)

        if len(matched) >= n:
            score = R1_BASE + extra_points(len(matched) - n, R1_EXTRA_CAP)
            reason = (
                f"{count_of(len(matched), 'failed password login')} for '{success.username}' "
                f"from {success.src_ip} within {window_text(window_s)}, "
                f"{followed_by_login(success)}"
            )
            alerts.append(build_alert("R1", score, reason, matched, success))
    return alerts


def rule_denied_then_login(events: list[Event], d: int = 1, window_s: int = 600) -> list[Alert]:
    """R2: a login_success from src_ip preceded, within window_s seconds, by at least d
    firewall denied events from the same src_ip. The denial must come first.
    """
    # Threat: a source the firewall blocked found another way in and logged on. The
    # order matters: a denial after the login does not show a block being bypassed.
    denials_by_ip = {}
    successes = []
    for event in sorted_complete_events(events):
        if event.event_action == EventAction.LOGIN_SUCCESS:
            successes.append(event)
        elif event.event_action == EventAction.DENIED:
            denials_by_ip.setdefault(event.src_ip, []).append(event)

    alerts = []
    for success in successes:
        matched = []
        for denial in denials_by_ip.get(success.src_ip, []):
            # The events come from two different files, so line numbers cannot break a
            # tie. A denial in the same second is not known to be first: not counted.
            gap = seconds_between(denial, success)
            if 0 < gap <= window_s:
                matched.append(denial)

        if len(matched) >= d:
            score = R2_BASE + extra_points(len(matched) - d, R2_EXTRA_CAP)
            reason = (
                f"{count_of(len(matched), 'firewall denial')} from {success.src_ip} "
                f"within {window_text(window_s)}, {followed_by_login(success)}"
            )
            alerts.append(build_alert("R2", score, reason, matched, success))
    return alerts


def run_rules(events: list[Event]) -> list[Alert]:
    """Run R1 and R2 with default parameters, then apply the +20 bonus to both alerts
    when they share the same login_success event (data dictionary section 8).
    """
    r1_alerts = rule_brute_force(events)
    r2_alerts = rule_denied_then_login(events)

    # The last matched event is always the login_success.
    r1_successes = {alert.matched_event_ids[-1] for alert in r1_alerts}
    r2_successes = {alert.matched_event_ids[-1] for alert in r2_alerts}
    shared = r1_successes & r2_successes

    # Two independent sources agreeing about one login is stronger evidence than either.
    final_alerts = []
    for alert in r1_alerts + r2_alerts:
        if alert.matched_event_ids[-1] in shared:
            score = alert.severity_score + BOTH_RULES_BONUS
            # Alerts are frozen, so make a changed copy.
            alert = replace(alert, severity_score=score, severity=severity_band(score))
        final_alerts.append(alert)
    return final_alerts


# ---------- helpers ----------

def parse_time(event: Event) -> datetime:
    """Turn "2026-11-24T14:22:01Z" into a datetime so times can be subtracted."""
    return datetime.strptime(event.timestamp_utc, "%Y-%m-%dT%H:%M:%SZ")


def time_order(event: Event) -> tuple[datetime, int]:
    """Sort key: time first, then line number for events in the same second."""
    return (parse_time(event), event.source_record_id)


def seconds_between(earlier: Event, later: Event) -> float:
    return (parse_time(later) - parse_time(earlier)).total_seconds()


def sorted_complete_events(events: list[Event]) -> list[Event]:
    """Drop events missing a required field, then sort. The rules cannot trust a record
    with no time, user or IP; the data-quality summary reports those instead."""
    complete = [event for event in events if event.is_complete()]
    return sorted(complete, key=time_order)


def extra_points(extra_events: int, cap: int) -> int:
    """+5 for each event beyond the threshold, up to the cap."""
    return min(extra_events * POINTS_PER_EXTRA_EVENT, cap)


def severity_band(score: int) -> str:
    if score >= CRITICAL_FROM:
        return "critical"
    if score >= HIGH_FROM:
        return "high"
    if score >= MEDIUM_FROM:
        return "medium"
    return "low"


def build_alert(rule_id: str, score: int, reason: str, matched: list[Event], success: Event) -> Alert:
    matched_ids = [event.event_id for event in matched]
    matched_ids.append(success.event_id)
    return Alert(
        # Made from the rule and the login, so rerunning gives the same ID.
        alert_id=f"{rule_id}:{success.event_id}",
        rule_id=rule_id,
        severity=severity_band(score),
        severity_score=score,
        detection_time=success.timestamp_utc,
        reason=reason,
        matched_event_ids=tuple(matched_ids),
    )


def count_of(number: int, noun: str) -> str:
    """"1 firewall denial", "5 firewall denials"."""
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def window_text(window_s: int) -> str:
    """"5 minutes" for whole minutes, otherwise "90 seconds"."""
    if window_s % 60 == 0:
        return count_of(window_s // 60, "minute")
    return count_of(window_s, "second")


def followed_by_login(success: Event) -> str:
    """The shared ending of every reason string."""
    clock = success.timestamp_utc.split("T")[1]
    return (
        f"followed by a successful login for '{success.username}' at {clock}. "
        "This is not proof of compromise; it is an indicator requiring analyst review."
    )
