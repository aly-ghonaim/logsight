"""Evaluation against ground truth. Owner: Member 4.

Scoring rules: docs/data_dictionary.md section 9 (attack-level TP/FP/FN).
This module is the ONLY code allowed to read ground_truth.csv.
"""
import csv
from pathlib import Path

from logsight.schema import Alert, make_event_id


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


def measure_latency(sizes: list[int]) -> list[dict]:
    """For each dataset size, time ingest + rules: median of 5 runs."""
    raise NotImplementedError("Member 4")


def sweep(n_values: list[int], w_values: list[int], seeds: list[int]) -> list[dict]:
    """Threshold sensitivity on tuning seeds only (never 101-103)."""
    raise NotImplementedError("Member 4")
