"""Evaluation against ground truth. Owner: Member 4.

Scoring rules: docs/data_dictionary.md section 9 (attack-level TP/FP/FN).
This module is the ONLY code allowed to read ground_truth.csv.

Usage (needs the loaders, storage and rules to be implemented):
    python -m logsight.evaluation sweep                      # tuning seeds 1-3
    python -m logsight.evaluation latency                    # 1k, 10k, 50k events
    python -m logsight.evaluation final --n 5 --window 300   # held-out seeds, ONCE
"""
import argparse
import csv
import os
import platform
import statistics
import tempfile
import time
from pathlib import Path

from logsight.generators.generate import generate
from logsight.ingestion.firewall_loader import load_firewall
from logsight.ingestion.ssh_loader import load_ssh
from logsight.rules import rule_brute_force, rule_denied_then_login, run_rules
from logsight.schema import Alert, EventAction, make_event_id
from logsight.storage import save, save_alerts

TUNING_SEEDS = [1, 2, 3]
HELD_OUT_SEEDS = [101, 102, 103]
SWEEP_N = list(range(3, 11))  # N = 3 to 10 failures
SWEEP_W = [minutes * 60 for minutes in range(1, 16)]  # W = 1 to 15 minutes, in seconds
LATENCY_SIZES = [2000, 10000, 50000]  # the hard cases add 1,135 fixed records, so 1,000 cannot be built
LATENCY_RUNS = 5


# ---- scoring ----------------------------------------------------------------

def read_attacks(ground_truth_csv: Path) -> dict:
    """Return {attack_id: set of event_ids} for every injected attack."""
    attacks = {}
    with open(ground_truth_csv, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["attack_id"] == "":  # benign and near-miss lines belong to no attack
                continue
            event_id = make_event_id(row["source_type"], int(row["source_record_id"]))
            if row["attack_id"] not in attacks:
                attacks[row["attack_id"]] = set()
            attacks[row["attack_id"]].add(event_id)
    return attacks


def divide(top: float, bottom: float) -> float:
    """top / bottom, or 0.0 when there is nothing to divide by."""
    if bottom == 0:
        return 0.0
    return top / bottom


def metrics(tp: int, fp: int, fn: int) -> dict:
    """Precision, recall and F1 from the three counts.

    A detector that raises no alerts gets precision 0.0, not 1.0: silence earns no credit.
    """
    precision = divide(tp, tp + fp)
    recall = divide(tp, tp + fn)
    f1 = divide(2 * precision * recall, precision + recall)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def match_alerts(alerts: list[Alert], attacks: dict) -> tuple[set, list]:
    """Return (ids of detected attacks, alerts that touched no attack).

    Threat model: what matters to an analyst is whether each intrusion was noticed,
    not how many of its log lines were matched. One shared event is enough, and a
    second alert on the same attack adds neither a hit nor a false positive.
    """
    detected = set()
    false_alerts = []
    for alert in alerts:
        touched_an_attack = False
        for attack_id, event_ids in attacks.items():
            if event_ids.intersection(alert.matched_event_ids):
                detected.add(attack_id)
                touched_an_attack = True
        if not touched_an_attack:
            false_alerts.append(alert)
    return detected, false_alerts


def score(alerts: list[Alert], ground_truth_csv: Path) -> dict:
    """Return {"tp", "fp", "fn", "precision", "recall", "f1"}.

    An attack is detected (TP) if at least one alert's matched_event_ids overlap it,
    missed (FN) if none do. An alert overlapping no attack is a false positive.
    """
    attacks = read_attacks(ground_truth_csv)
    detected, false_alerts = match_alerts(alerts, attacks)
    return metrics(len(detected), len(false_alerts), len(attacks) - len(detected))


def login_level(alerts: list[Alert], events: list, ground_truth_csv: Path) -> dict:
    """Score every successful SSH login as attack or benign, so true negatives exist.

    score() counts attacks, which has no true negatives and so no accuracy. Here each
    login is one case: an attack login is the success line of an attack, and a login
    is flagged when any alert's evidence contains it. Adds "tn" and "accuracy".
    """
    attack_events = set().union(*read_attacks(ground_truth_csv).values())
    flagged = {event_id for alert in alerts for event_id in alert.matched_event_ids}
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for event in events:
        if event.event_action != EventAction.LOGIN_SUCCESS:
            continue
        actual = event.event_id in attack_events
        predicted = event.event_id in flagged
        counts[("t" if actual == predicted else "f") + ("p" if predicted else "n")] += 1
    result = metrics(counts["tp"], counts["fp"], counts["fn"])
    result["tn"] = counts["tn"]
    result["accuracy"] = divide(counts["tp"] + counts["tn"], sum(counts.values()))
    return result


def read_scenarios(ground_truth_csv: Path) -> dict:
    """Return {event_id: scenario name} for every labelled record."""
    scenarios = {}
    with open(ground_truth_csv, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            event_id = make_event_id(row["source_type"], int(row["source_record_id"]))
            scenarios[event_id] = row["scenario"]
    return scenarios


def explain_errors(alerts: list[Alert], ground_truth_csv: Path) -> dict:
    """Name the scenario behind every miss and every false alert.

    Returns {"missed_attacks": [(attack_id, scenario)],
             "false_alerts": [(alert_id, rule_id, scenario)]}.
    """
    attacks = read_attacks(ground_truth_csv)
    scenario_of = read_scenarios(ground_truth_csv)
    detected, false_alerts = match_alerts(alerts, attacks)

    missed = []
    for attack_id in sorted(attacks):
        if attack_id not in detected:
            any_event = min(attacks[attack_id])  # all events of one attack share a scenario
            missed.append((attack_id, scenario_of[any_event]))

    wrong = []
    for alert in false_alerts:
        scenarios = set()
        for event_id in alert.matched_event_ids:
            scenarios.add(scenario_of.get(event_id, "unknown"))
        wrong.append((alert.alert_id, alert.rule_id, "+".join(sorted(scenarios))))

    return {"missed_attacks": missed, "false_alerts": wrong}


# ---- running the pipeline on generated data ---------------------------------

def load_dataset(folder: Path) -> tuple[list, list]:
    """Read both log files of a dataset. Returns (events, issues)."""
    ssh_events, ssh_issues = load_ssh(folder / "ssh_auth.log")
    firewall_events, firewall_issues = load_firewall(folder / "firewall.csv")
    return ssh_events + firewall_events, ssh_issues + firewall_issues


def load_datasets(seeds: list[int], work_dir: Path) -> list[tuple]:
    """Generate and load one dataset per seed: (events, R2 alerts, label file)."""
    datasets = []
    for seed in seeds:
        folder = generate(seed, work_dir / f"seed_{seed}")
        events, _ = load_dataset(folder)
        r2_alerts = rule_denied_then_login(events)  # R2 does not depend on N or W
        datasets.append((events, r2_alerts, folder / "ground_truth.csv"))
    return datasets


def evaluate(n: int, window_s: int, datasets: list[tuple]) -> dict:
    """Score R1(n, window_s) together with R2, adding the counts over all datasets."""
    tp = fp = fn = 0
    for events, r2_alerts, ground_truth_csv in datasets:
        alerts = rule_brute_force(events, n=n, window_s=window_s) + r2_alerts
        result = score(alerts, ground_truth_csv)
        tp += result["tp"]
        fp += result["fp"]
        fn += result["fn"]
    row = {"n": n, "window_s": window_s}
    row.update(metrics(tp, fp, fn))
    return row


def count_errors(n: int, window_s: int, datasets: list[tuple]) -> dict:
    """How many misses and false alerts each scenario caused, for the paper's discussion."""
    counts = {}
    for events, r2_alerts, ground_truth_csv in datasets:
        alerts = rule_brute_force(events, n=n, window_s=window_s) + r2_alerts
        errors = explain_errors(alerts, ground_truth_csv)
        keys = []
        for _, scenario in errors["missed_attacks"]:
            keys.append(f"missed: {scenario}")
        for _, _, scenario in errors["false_alerts"]:
            keys.append(f"false alert: {scenario}")
        for key in keys:
            counts[key] = counts.get(key, 0) + 1
    return counts


def sweep(n_values: list[int], w_values: list[int], seeds: list[int]) -> list[dict]:
    """Threshold sensitivity on tuning seeds only (never 101-103). w_values are seconds."""
    for seed in seeds:
        if seed in HELD_OUT_SEEDS:
            raise ValueError(f"seed {seed} is held out: tuning on it would inflate the final results")
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        datasets = load_datasets(seeds, Path(tmp))
        for n in n_values:
            for window_s in w_values:
                rows.append(evaluate(n, window_s, datasets))
    return rows


def final_run(n: int, window_s: int) -> dict:
    """The held-out measurement. Run it once, after N and W are frozen."""
    with tempfile.TemporaryDirectory() as tmp:
        datasets = load_datasets(HELD_OUT_SEEDS, Path(tmp))
        row = evaluate(n, window_s, datasets)
        row["errors"] = count_errors(n, window_s, datasets)
    return row


# ---- latency ----------------------------------------------------------------

def count_lines(folder: Path) -> int:
    """Number of log records in a dataset (the CSV header is not a record)."""
    ssh_lines = (folder / "ssh_auth.log").read_text(encoding="utf-8").splitlines()
    firewall_lines = (folder / "firewall.csv").read_text(encoding="utf-8").splitlines()
    return len(ssh_lines) + len(firewall_lines) - 1


def make_dataset(size: int, folder: Path) -> Path:
    """Write a synthetic dataset with about `size` records.

    Only the benign_normal scenario grows with size (3 records each), so we count
    everything else first and fill the rest with benign traffic.
    """
    generate(1, folder, benign_count=0)
    fixed = count_lines(folder)
    return generate(1, folder, benign_count=max(0, (size - fixed) // 3))


def measure_latency(sizes: list[int]) -> list[dict]:
    """For each dataset size, time ingest + rules: median of 5 runs.

    Timed: parse both files, save events to a new SQLite file, run R1 and R2,
    save the alerts. Not timed: generating the data and starting Python.
    """
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for size in sizes:
            folder = make_dataset(size, Path(tmp) / f"size_{size}")
            seconds = []
            for run in range(LATENCY_RUNS):
                db = Path(tmp) / f"size_{size}_run_{run}.db"
                start = time.perf_counter()
                events, issues = load_dataset(folder)
                save(db, events, issues)
                save_alerts(db, run_rules(events))
                seconds.append(time.perf_counter() - start)
            rows.append({"size": size, "events": len(events), "median_s": statistics.median(seconds),
                         "min_s": min(seconds), "max_s": max(seconds)})
    return rows


# ---- command line -----------------------------------------------------------

def machine_spec() -> str:
    """The machine a latency number was measured on. Add your laptop model and RAM by hand."""
    return (f"{platform.system()} {platform.release()}, {platform.machine()}, "
            f"{os.cpu_count()} CPUs, Python {platform.python_version()}")


def print_table(rows: list[dict], columns: list[str]) -> None:
    """Print rows as a Markdown table, ready to paste into docs/experiment_log.md."""
    print("| " + " | ".join(columns) + " |")
    print("|" + " --- |" * len(columns))
    for row in rows:
        cells = []
        for column in columns:
            value = row[column]
            if isinstance(value, float):
                value = f"{value:.3f}"
            cells.append(str(value))
        print("| " + " | ".join(cells) + " |")


def main() -> None:
    parser = argparse.ArgumentParser(description="LogSight evaluation.")
    parser.add_argument("command", choices=["sweep", "latency", "final"])
    parser.add_argument("--n", type=int, help="frozen N (final only)")
    parser.add_argument("--window", type=int, help="frozen W in seconds (final only)")
    args = parser.parse_args()

    score_columns = ["n", "window_s", "tp", "fp", "fn", "precision", "recall", "f1"]
    if args.command == "sweep":
        print_table(sweep(SWEEP_N, SWEEP_W, TUNING_SEEDS), score_columns)
    elif args.command == "latency":
        print(machine_spec())
        print_table(measure_latency(LATENCY_SIZES), ["size", "events", "median_s", "min_s", "max_s"])
    else:
        if args.n is None or args.window is None:
            parser.error("final needs --n and --window (the frozen values)")
        row = final_run(args.n, args.window)
        print_table([row], score_columns)
        print("Errors by scenario:", row["errors"])


if __name__ == "__main__":
    main()
