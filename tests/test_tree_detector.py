"""Tests for the decision-tree detector and its comparison with R1/R2."""
from logsight.schema import EventAction
from logsight.tree_detector import (
    ATTACK_SCENARIOS,
    FEATURES,
    NO_FAILURE,
    build_candidates,
    compare,
    detect,
    fit_tree,
    labels_for,
    leave_one_out,
)
from tests.fixtures import (
    FAIL,
    OK,
    brute_force_then_success,
    denied_then_login,
    failures_outside_window,
    firewall_event,
    ssh_event,
)

DENIED = EventAction.DENIED


def normal_login():
    return [ssh_event(1, "09:00:00", OK, "alice", "198.51.100.7")]


def distributed_attack():
    """Three IPs guess twice each at 'deploy'; the last IP gets in."""
    events = []
    line = 1
    for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
        for _ in range(2):
            events.append(ssh_event(line, f"14:00:{line:02d}", FAIL, "deploy", ip))
            line += 1
    events.append(ssh_event(line, "14:00:30", OK, "deploy", "192.0.2.3"))
    return events


# ---------- features ----------

def test_fast_failures_for_the_same_user_and_ip_are_counted():
    [candidate] = build_candidates(brute_force_then_success())
    assert candidate.login.event_id == "ssh_auth:6"
    assert candidate.features["fails_user_ip_5min"] == 5
    assert candidate.features["fails_user_ip_1h"] == 5
    assert candidate.features["denies_ip_10min"] == 0
    assert candidate.features["seconds_since_last_fail"] == 9
    assert [e.event_id for e in candidate.evidence] == [f"ssh_auth:{i}" for i in range(1, 6)]


def test_slow_failures_count_in_the_hour_but_not_in_five_minutes():
    [candidate] = build_candidates(failures_outside_window())
    assert candidate.features["fails_user_ip_5min"] == 0
    assert candidate.features["fails_user_ip_1h"] == 5
    assert candidate.features["seconds_since_last_fail"] == 600


def test_failures_from_several_ips_count_for_the_user():
    [candidate] = build_candidates(distributed_attack())
    assert candidate.features["fails_user_ip_5min"] == 2
    assert candidate.features["fails_user_any_ip_10min"] == 6
    assert candidate.features["failing_ips_user_10min"] == 3


def test_a_denial_must_come_before_the_login():
    [candidate] = build_candidates(denied_then_login())
    assert candidate.features["denies_ip_10min"] == 1

    same_second = [firewall_event(2, "14:22:30", DENIED, "192.0.2.45"),
                   ssh_event(1, "14:22:30", OK, "deploy", "192.0.2.45")]
    [candidate] = build_candidates(same_second)
    assert candidate.features["denies_ip_10min"] == 0


def test_a_login_with_no_history_has_zero_counts():
    [candidate] = build_candidates(normal_login())
    assert candidate.features["fails_user_ip_1h"] == 0
    assert candidate.features["failing_ips_user_10min"] == 0
    assert candidate.features["seconds_since_last_fail"] == NO_FAILURE
    assert candidate.evidence == []


# ---------- labels, training, detection ----------

def test_labels_mark_logins_that_belong_to_an_attack():
    candidates = build_candidates(brute_force_then_success())
    attacks = {"A001": {"ssh_auth:1", "ssh_auth:6"}}
    assert labels_for(candidates, attacks) == [1]
    assert labels_for(candidates, {}) == [0]


def test_detect_raises_a_dt_alert_that_ends_with_the_login():
    candidates = build_candidates(brute_force_then_success()) + build_candidates(normal_login())
    tree = fit_tree(candidates, [1, 0])

    [alert] = detect(tree, brute_force_then_success())
    assert alert.rule_id == "DT"
    assert alert.matched_event_ids == tuple(f"ssh_auth:{i}" for i in range(1, 7))
    # Several features separate these two logins equally well, so any one may be the split.
    assert any(name in alert.reason for name in FEATURES)
    assert "indicator requiring analyst review" in alert.reason

    assert detect(tree, normal_login()) == []


def test_compare_scores_both_detectors_on_each_test_seed(tmp_path):
    _tree, rows = compare([1], [101], tmp_path, benign_count=50)
    assert [(row["detector"], row["seed"]) for row in rows] == [("R1+R2", 101), ("DT", 101)]
    for row in rows:
        assert 0.0 <= row["precision"] <= 1.0
        assert row["seconds"] >= 0.0
        assert 0.0 <= row["accuracy"] <= 1.0  # per login, see evaluation.login_level


def test_leave_one_out_reports_the_baseline_and_each_attack_scenario(tmp_path):
    rows = leave_one_out([1], [101], tmp_path, benign_count=50)
    assert [row["left_out"] for row in rows] == ["none"] + ATTACK_SCENARIOS
    for row in rows:
        assert 0.0 <= row["recall"] <= 1.0
        assert 0.0 <= row["f1"] <= 1.0


def test_shap_importance_ranks_every_feature_once(tmp_path):
    from logsight.tree_detector import feature_rows, read_logs, shap_importance, train
    from logsight.generators.generate import generate
    tree = train([1], tmp_path, 50)
    rows = feature_rows(build_candidates(read_logs(generate(101, tmp_path / "test", 50))))
    ranking = shap_importance(tree, rows)
    assert sorted(name for name, _ in ranking) == sorted(FEATURES)
    values = [value for _, value in ranking]
    assert values == sorted(values, reverse=True) and min(values) >= 0


def test_shap_reason_names_the_features_that_pushed_towards_attack(tmp_path):
    from logsight.tree_detector import feature_rows, read_logs, shap_reason, train
    from logsight.generators.generate import generate
    tree = train([1], tmp_path, 50)
    rows = feature_rows(build_candidates(read_logs(generate(101, tmp_path / "test", 50))))
    reason = shap_reason(tree, rows[0])
    assert reason.startswith("SHAP: ")
    assert any(name in reason for name in FEATURES)
