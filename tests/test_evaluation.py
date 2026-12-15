"""Tests for the evaluation harness (data dictionary section 9).

The scorer is checked on hand-written truth tables, so these tests do not
depend on the loaders, the storage or the rules being finished.
"""
import csv

from logsight import evaluation
from logsight.generators.generate import generate
from logsight.schema import Alert


def write_truth(folder, rows):
    """rows: (source_type, source_record_id, scenario, attack_id)."""
    path = folder / "ground_truth.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["source_type", "source_record_id", "scenario", "attack_id"])
        writer.writerows(rows)
    return path


def alert(alert_id, event_ids, rule_id="R1"):
    return Alert(alert_id=alert_id, rule_id=rule_id, severity="medium", severity_score=40,
                 detection_time="2026-11-24T10:00:00Z", reason="test alert",
                 matched_event_ids=tuple(event_ids))


TWO_ATTACKS = [
    ("ssh_auth", 1, "attack_brute_force", "A001"),
    ("ssh_auth", 2, "attack_brute_force", "A001"),
    ("firewall", 2, "attack_denied_then_login", "A002"),
    ("ssh_auth", 3, "attack_denied_then_login", "A002"),
    ("ssh_auth", 4, "near_miss_outside_window", ""),
]


# ---- score() ----------------------------------------------------------------

def test_one_detected_one_missed_one_false_positive(tmp_path):
    truth = write_truth(tmp_path, TWO_ATTACKS)
    alerts = [alert("a1", ["ssh_auth:1", "ssh_auth:2"]),  # hits attack A001
              alert("a2", ["ssh_auth:4"])]                # hits only a near miss
    result = evaluation.score(alerts, truth)
    assert result == {"tp": 1, "fp": 1, "fn": 1, "precision": 0.5, "recall": 0.5, "f1": 0.5}


def test_two_alerts_on_the_same_attack_count_once(tmp_path):
    truth = write_truth(tmp_path, TWO_ATTACKS)
    alerts = [alert("a1", ["ssh_auth:1"]), alert("a2", ["ssh_auth:2"], rule_id="R2")]
    result = evaluation.score(alerts, truth)
    assert (result["tp"], result["fp"], result["fn"]) == (1, 0, 1)


def test_one_alert_touching_two_attacks_detects_both(tmp_path):
    truth = write_truth(tmp_path, TWO_ATTACKS)
    result = evaluation.score([alert("a1", ["ssh_auth:1", "ssh_auth:3"])], truth)
    assert (result["tp"], result["fp"], result["fn"]) == (2, 0, 0)


def test_source_type_is_part_of_the_join_key(tmp_path):
    # firewall line 2 belongs to A002, but ssh_auth line 2 belongs to A001.
    truth = write_truth(tmp_path, [("firewall", 2, "attack_denied_then_login", "A002")])
    result = evaluation.score([alert("a1", ["ssh_auth:2"])], truth)
    assert (result["tp"], result["fp"], result["fn"]) == (0, 1, 1)


def test_no_alerts_does_not_divide_by_zero(tmp_path):
    truth = write_truth(tmp_path, TWO_ATTACKS)
    result = evaluation.score([], truth)
    assert result == {"tp": 0, "fp": 0, "fn": 2, "precision": 0.0, "recall": 0.0, "f1": 0.0}


def test_no_attacks_does_not_divide_by_zero(tmp_path):
    truth = write_truth(tmp_path, [("ssh_auth", 1, "benign_normal", "")])
    result = evaluation.score([alert("a1", ["ssh_auth:1"])], truth)
    assert result == {"tp": 0, "fp": 1, "fn": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0}


def test_a_perfect_detector_on_real_generator_output_scores_one(tmp_path):
    """Checks the join against the generator's real file format, not only our toy rows."""
    folder = generate(seed=1, out_dir=tmp_path)
    events_of_attack = {}
    with open(folder / "ground_truth.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["attack_id"]:
                event_id = f"{row['source_type']}:{row['source_record_id']}"
                events_of_attack.setdefault(row["attack_id"], []).append(event_id)
    alerts = [alert(attack_id, ids) for attack_id, ids in events_of_attack.items()]

    result = evaluation.score(alerts, folder / "ground_truth.csv")

    assert (result["tp"], result["fp"], result["fn"]) == (len(events_of_attack), 0, 0)
    assert result["f1"] == 1.0
