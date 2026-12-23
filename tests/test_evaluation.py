"""Tests for the evaluation harness (data dictionary section 9).

The scorer is checked on hand-written truth tables, so these tests do not
depend on the loaders, the storage or the rules being finished.
"""
import csv
from types import SimpleNamespace

import pytest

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


def test_errors_are_named_by_scenario(tmp_path):
    truth = write_truth(tmp_path, TWO_ATTACKS)
    errors = evaluation.explain_errors([alert("a9", ["ssh_auth:4"])], truth)
    assert errors["missed_attacks"] == [("A001", "attack_brute_force"),
                                        ("A002", "attack_denied_then_login")]
    assert errors["false_alerts"] == [("a9", "R1", "near_miss_outside_window")]


# ---- sweep() and final_run() ------------------------------------------------

def fake_pipeline(monkeypatch):
    """Replace the teammates' code: the fake R1 'finds' attacks only when n <= 6."""
    def fake_load(path):
        return [], []

    def fake_brute_force(events, n=5, window_s=300):
        if n <= 6:
            return [alert("hit", ["ssh_auth:1"])]
        return []

    def fake_denied(events, d=1, window_s=600):
        return []

    def fake_generate(seed, out_dir, benign_count=720):
        out_dir.mkdir(parents=True, exist_ok=True)
        write_truth(out_dir, [("ssh_auth", 1, "attack_brute_force", "A001")])
        return out_dir

    monkeypatch.setattr(evaluation, "load_ssh", fake_load)
    monkeypatch.setattr(evaluation, "load_firewall", fake_load)
    monkeypatch.setattr(evaluation, "rule_brute_force", fake_brute_force)
    monkeypatch.setattr(evaluation, "rule_denied_then_login", fake_denied)
    monkeypatch.setattr(evaluation, "generate", fake_generate)


def test_sweep_adds_up_counts_over_the_seeds(monkeypatch):
    fake_pipeline(monkeypatch)
    rows = evaluation.sweep(n_values=[5, 7], w_values=[300], seeds=[1, 2, 3])
    assert [(r["n"], r["window_s"], r["tp"], r["fp"], r["fn"]) for r in rows] == [
        (5, 300, 3, 0, 0),
        (7, 300, 0, 0, 3),
    ]
    assert rows[0]["recall"] == 1.0
    assert rows[1]["recall"] == 0.0


@pytest.mark.parametrize("seed", [101, 102, 103])
def test_sweep_refuses_held_out_seeds(monkeypatch, seed):
    fake_pipeline(monkeypatch)
    with pytest.raises(ValueError):
        evaluation.sweep(n_values=[5], w_values=[300], seeds=[1, seed])


def test_final_run_uses_only_the_held_out_seeds(monkeypatch):
    fake_pipeline(monkeypatch)
    seeds_used = []
    fake = evaluation.generate

    def recording_generate(seed, out_dir, benign_count=720):
        seeds_used.append(seed)
        return fake(seed, out_dir)

    monkeypatch.setattr(evaluation, "generate", recording_generate)
    result = evaluation.final_run(n=5, window_s=300)
    assert seeds_used == [101, 102, 103]
    assert (result["n"], result["window_s"], result["tp"], result["fn"]) == (5, 300, 3, 0)


# ---- measure_latency() ------------------------------------------------------

def test_latency_is_the_median_of_five_runs(monkeypatch):
    fake_pipeline(monkeypatch)
    monkeypatch.setattr(evaluation, "make_dataset", lambda size, folder: folder)
    monkeypatch.setattr(evaluation, "save", lambda db, events, issues: None)
    monkeypatch.setattr(evaluation, "run_rules", lambda events: [])
    monkeypatch.setattr(evaluation, "save_alerts", lambda db, alerts: None)
    # perf_counter is read at the start and end of each run: durations 1, 9, 2, 3, 100.
    ticks = iter([0, 1, 10, 19, 20, 22, 30, 33, 40, 140])
    monkeypatch.setattr(evaluation, "time", SimpleNamespace(perf_counter=lambda: next(ticks)))

    rows = evaluation.measure_latency([1000])

    assert rows[0]["size"] == 1000
    assert rows[0]["median_s"] == 3
    assert (rows[0]["min_s"], rows[0]["max_s"]) == (1, 100)


def test_latency_datasets_are_close_to_the_requested_size(tmp_path):
    for size in (1000, 10000):
        folder = evaluation.make_dataset(size, tmp_path / str(size))
        ssh_lines = len((folder / "ssh_auth.log").read_text().splitlines())
        firewall_rows = len((folder / "firewall.csv").read_text().splitlines()) - 1
        assert abs(ssh_lines + firewall_rows - size) <= size * 0.05


# ---- command line ------------------------------------------------------------

def run_command(monkeypatch, *words):
    monkeypatch.setattr("sys.argv", ["evaluation", *words])
    evaluation.main()


def test_sweep_command_prints_a_markdown_table(monkeypatch, capsys):
    fake_pipeline(monkeypatch)
    run_command(monkeypatch, "sweep")
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "| n | window_s | tp | fp | fn | precision | recall | f1 |"
    assert len(lines) == 2 + 8 * 15  # header, divider, one row per (N, W)
    assert lines[2] == "| 3 | 60 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |"


def test_final_command_needs_the_frozen_values(monkeypatch):
    fake_pipeline(monkeypatch)
    with pytest.raises(SystemExit):
        run_command(monkeypatch, "final")


def test_final_command_reports_errors_by_scenario(monkeypatch, capsys):
    fake_pipeline(monkeypatch)
    run_command(monkeypatch, "final", "--n", "7", "--window", "300")
    output = capsys.readouterr().out
    assert "| 7 | 300 | 0 | 0 | 3 |" in output
    assert "'missed: attack_brute_force': 3" in output


def test_latency_command_names_the_machine(monkeypatch, capsys):
    monkeypatch.setattr(evaluation, "measure_latency", lambda sizes: [
        {"size": 1000, "events": 990, "median_s": 0.5, "min_s": 0.4, "max_s": 0.6}])
    run_command(monkeypatch, "latency")
    output = capsys.readouterr().out
    assert "CPUs, Python" in output
    assert "| 1000 | 990 | 0.500 | 0.400 | 0.600 |" in output


def login(record_id, action="login_success"):
    from logsight.schema import EventAction
    return SimpleNamespace(event_id=f"ssh_auth:{record_id}", event_action=EventAction(action))


def test_login_level_counts_every_successful_login(tmp_path):
    truth = write_truth(tmp_path, TWO_ATTACKS)
    # ssh 2 and 3 are the attacks' successes, ssh 4 and 5 are benign logins.
    events = [login(1, "login_failed"), login(2), login(3), login(4), login(5)]
    alerts = [alert("a1", ["ssh_auth:1", "ssh_auth:2"]), alert("a2", ["ssh_auth:4"])]
    result = evaluation.login_level(alerts, events, truth)
    assert (result["tp"], result["fp"], result["fn"], result["tn"]) == (1, 1, 1, 1)
    assert result["accuracy"] == 0.5


def test_a_silent_detector_still_gets_high_accuracy(tmp_path):
    # 1 attack login among 10: saying "benign" every time is 90% accurate and useless.
    truth = write_truth(tmp_path, [("ssh_auth", 1, "attack_brute_force", "A001")])
    events = [login(n) for n in range(1, 11)]
    result = evaluation.login_level([], events, truth)
    assert result["accuracy"] == 0.9
    assert result["recall"] == 0.0
