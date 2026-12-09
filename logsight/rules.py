"""Correlation rules and severity. Owner: Member 3.

Definitions: docs/data_dictionary.md sections 6, 7 and 8.
Rules must skip events where event.is_complete() is False.
"""
from logsight.schema import Alert, Event


def rule_brute_force(events: list[Event], n: int = 5, window_s: int = 300) -> list[Alert]:
    """R1: a login_success preceded by at least n password login_failed events for the
    same (username, src_ip) within a sliding window of window_s seconds ending at the
    success. Usernames are compared case-insensitively.
    """
    raise NotImplementedError("Member 3: implement in branch m3/rules")


def rule_denied_then_login(events: list[Event], d: int = 1, window_s: int = 600) -> list[Alert]:
    """R2: a login_success from src_ip preceded, within window_s seconds, by at least d
    firewall denied events from the same src_ip. The denial must come first.
    """
    raise NotImplementedError("Member 3")


def run_rules(events: list[Event]) -> list[Alert]:
    """Run R1 and R2 with default parameters, then apply the +20 bonus to both alerts
    when they share the same login_success event (data dictionary section 8).
    """
    raise NotImplementedError("Member 3")
