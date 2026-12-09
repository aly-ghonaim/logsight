"""Tests for the shared schema contract and the fixtures everyone builds on."""
import dataclasses

import pytest

from logsight.schema import EventAction, make_event_id
from tests.fixtures import brute_force_then_success, denied_then_login, ssh_event


def test_event_id_is_deterministic():
    assert make_event_id("ssh_auth", 17) == "ssh_auth:17"


def test_complete_event_is_complete():
    assert all(e.is_complete() for e in brute_force_then_success() + denied_then_login())


def test_missing_required_field_makes_event_incomplete():
    event = dataclasses.replace(ssh_event(1, "10:00:00", EventAction.LOGIN_FAILED, "x", "192.0.2.1"),
                                timestamp_utc=None)
    assert not event.is_complete()


def test_events_cannot_be_modified():
    event = brute_force_then_success()[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        event.username = "someone_else"


def test_unknown_action_is_rejected():
    with pytest.raises(ValueError):
        EventAction("failed_login")
