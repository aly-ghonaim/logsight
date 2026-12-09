"""Evaluation against ground truth. Owner: Member 4.

Scoring rules: docs/data_dictionary.md section 9 (attack-level TP/FP/FN).
This module is the ONLY code allowed to read ground_truth.csv.
"""
from pathlib import Path

from logsight.schema import Alert


def score(alerts: list[Alert], ground_truth_csv: Path) -> dict:
    """Return {"tp", "fp", "fn", "precision", "recall", "f1"}.

    An attack is detected (TP) if at least one alert's matched_event_ids overlap it,
    missed (FN) if none do. An alert overlapping no attack is a false positive.
    """
    raise NotImplementedError("Member 4: implement in branch m4/evaluation")


def measure_latency(sizes: list[int]) -> list[dict]:
    """For each dataset size, time ingest + rules: median of 5 runs."""
    raise NotImplementedError("Member 4")


def sweep(n_values: list[int], w_values: list[int], seeds: list[int]) -> list[dict]:
    """Threshold sensitivity on tuning seeds only (never 101-103)."""
    raise NotImplementedError("Member 4")
