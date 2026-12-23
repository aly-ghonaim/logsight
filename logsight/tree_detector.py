"""Decision-tree detector, benchmarked against rules R1 and R2. Owner: Member 1.

Run:  python -m logsight.tree_detector
Trains on seeds 1-3, then scores both detectors on held-out seeds 101-103
(data dictionary section 9) with the same scorer, evaluation.score().

Threat model: the same attacks R1 and R2 look for (password guessing, and a login
from a source the firewall blocked), plus their harder variants: slow guessing and
guessing spread over several IPs. Here the thresholds are learned from labelled
training data instead of being written by hand.

The tree sees only counts and timings. It never sees usernames, IP addresses or
ports: the generator chooses those per scenario, so a tree that used them would
learn our generator, not attacker behaviour.

Labels: only evaluation.read_attacks opens ground_truth.csv, and only for the
training seeds. Detection never sees labels.
"""
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import shap
from sklearn.tree import DecisionTreeClassifier, export_text

from logsight import evaluation
from logsight.generators.generate import generate
from logsight.ingestion.firewall_loader import load_firewall
from logsight.ingestion.ssh_loader import load_ssh
from logsight.rules import build_alert, followed_by_login, parse_time, run_rules, sorted_complete_events
from logsight.schema import Alert, Event, EventAction

# What the tree may look at for each successful login. The order matters: it is the
# column order of the training table.
FEATURES = (
    "fails_user_ip_5min",       # R1's own signal: password failures, same user and IP, 5 min
    "fails_user_ip_1h",         # the same over an hour, so slow guessing still shows
    "fails_user_any_ip_10min",  # failures for this account from ANY IP in 10 min
    "failing_ips_user_10min",   # how many different IPs those failures came from
    "denies_ip_10min",          # R2's own signal: firewall denials of this IP in 10 min
    "seconds_since_last_fail",  # since this account's most recent failure, from any IP
)
LOOK_BACK_S = 3600       # the longest window above
NO_FAILURE = LOOK_BACK_S  # "seconds since last failure" when there was none in the hour
MAX_DEPTH = 4            # shallow enough to read the whole tree out loud
TRAIN_SEEDS = [1, 2, 3]
TEST_SEEDS = [101, 102, 103]
# Attack types the generator injects. Leaving one out of training shows whether the
# tree learned attacker behaviour or only the attack types it was shown.
ATTACK_SCENARIOS = ["attack_brute_force", "attack_denied_then_login",
                    "attack_slow_brute_force", "attack_distributed_brute_force"]


@dataclass(frozen=True)
class Candidate:
    """One successful login, the numbers the tree decides on, and the events behind them."""

    login: Event
    features: dict
    evidence: list


# ---------- features ----------

def build_candidates(events: list[Event]) -> list[Candidate]:
    """One Candidate per complete login_success, described by the hour before it."""
    ordered = sorted_complete_events(events)
    # Parse each timestamp once: re-parsing inside the look-back loop made this 50x slower.
    times = [parse_time(event) for event in ordered]
    candidates = []
    for index in range(len(ordered)):
        if ordered[index].event_action == EventAction.LOGIN_SUCCESS:
            candidates.append(describe_login(ordered[index], events_before(ordered, times, index)))
    return candidates


def events_before(ordered: list[Event], times: list, index: int) -> list[tuple[Event, float]]:
    """(event, seconds before the login) for the hour before ordered[index], newest first."""
    login = ordered[index]
    earlier = []
    for j in range(index - 1, -1, -1):
        event = ordered[j]
        gap = (times[index] - times[j]).total_seconds()
        if gap > LOOK_BACK_S:
            break  # the list is in time order, so everything further back is older still
        # Two files cannot order events within one second, so a firewall record in the
        # login's own second is not known to come first (the same choice as R2).
        if event.source_type != login.source_type and gap == 0:
            continue
        earlier.append((event, gap))
    return earlier


def describe_login(login: Event, earlier: list[tuple[Event, float]]) -> Candidate:
    """Count the failures and denials that matter for this login."""
    features = {name: 0 for name in FEATURES}
    features["seconds_since_last_fail"] = NO_FAILURE
    failing_ips = set()
    evidence = []
    for event, gap in earlier:  # newest first
        used = False
        if is_password_failure(event) and event.username.lower() == login.username.lower():
            if features["seconds_since_last_fail"] == NO_FAILURE:
                features["seconds_since_last_fail"] = int(gap)  # the first one seen is the newest
            if event.src_ip == login.src_ip:
                features["fails_user_ip_1h"] += 1
                used = True
                if gap <= 300:
                    features["fails_user_ip_5min"] += 1
            if gap <= 600:
                features["fails_user_any_ip_10min"] += 1
                failing_ips.add(event.src_ip)
                used = True
        elif event.event_action == EventAction.DENIED and event.src_ip == login.src_ip and gap <= 600:
            features["denies_ip_10min"] += 1
            used = True
        if used:
            evidence.append(event)
    features["failing_ips_user_10min"] = len(failing_ips)
    evidence.reverse()  # oldest first, like the rules' alerts
    return Candidate(login=login, features=features, evidence=evidence)


def is_password_failure(event: Event) -> bool:
    # Same as R1: a rejected SSH key is not somebody guessing a password.
    return event.event_action == EventAction.LOGIN_FAILED and event.auth_method == "password"


def feature_rows(candidates: list[Candidate]) -> list[list[int]]:
    """The training table: one row per login, one column per feature, in FEATURES order."""
    rows = []
    for candidate in candidates:
        rows.append([candidate.features[name] for name in FEATURES])
    return rows


# ---------- labels and training ----------

def labels_for(candidates: list[Candidate], attacks: dict) -> list[int]:
    """1 if the login is part of an injected attack, else 0. attacks comes from
    evaluation.read_attacks, the only code that reads ground_truth.csv."""
    attack_events = set()
    for event_ids in attacks.values():
        attack_events.update(event_ids)
    labels = []
    for candidate in candidates:
        labels.append(1 if candidate.login.event_id in attack_events else 0)
    return labels


def fit_tree(candidates: list[Candidate], labels: list[int]) -> DecisionTreeClassifier:
    if set(labels) != {0, 1}:
        raise ValueError("training data needs both attack logins and normal logins")
    # random_state fixes which feature wins a tie, so the same data gives the same tree.
    tree = DecisionTreeClassifier(max_depth=MAX_DEPTH, random_state=0)
    tree.fit(feature_rows(candidates), labels)
    return tree


# ---------- detection ----------

def detect(tree: DecisionTreeClassifier, events: list[Event]) -> list[Alert]:
    """A DT alert for every login the tree finds more attack-like than not."""
    candidates = build_candidates(events)
    if not candidates:
        return []
    rows = feature_rows(candidates)
    probabilities = tree.predict_proba(rows)  # columns follow tree.classes_, which is [0, 1]
    alerts = []
    for candidate, row, probability in zip(candidates, rows, probabilities):
        attack_share = probability[1]
        if attack_share < 0.5:
            continue
        score = round(100 * attack_share)
        reason = (f"Decision tree ({score}% of similar training logins were attacks): "
                  f"{explain(tree, row)}, {followed_by_login(candidate.login)}")
        alerts.append(build_alert("DT", score, reason, candidate.evidence, candidate.login))
    return alerts


def explain(tree: DecisionTreeClassifier, row: list[int]) -> str:
    """The if/else tests this login passed on its way down the tree, in order."""
    steps = []
    for node in tree.decision_path([row]).indices:
        column = tree.tree_.feature[node]
        if column < 0:  # a leaf: no test here
            continue
        threshold = tree.tree_.threshold[node]
        sign = "<=" if row[column] <= threshold else ">"
        steps.append(f"{FEATURES[column]} = {row[column]} {sign} {threshold:g}")
    return ", ".join(steps)


# ---------- the comparison ----------

def read_logs(folder: Path) -> list[Event]:
    """Both sources of one generated dataset. Ingest issues are not needed here."""
    ssh_events, _ = load_ssh(folder / "ssh_auth.log")
    firewall_events, _ = load_firewall(folder / "firewall.csv")
    return ssh_events + firewall_events


def train(seeds: list[int], work_dir: Path, benign_count: int, skip=()) -> DecisionTreeClassifier:
    candidates = []
    labels = []
    for seed in seeds:
        folder = generate(seed, work_dir / f"seed{seed}", benign_count, skip)
        seed_candidates = build_candidates(read_logs(folder))
        candidates += seed_candidates
        labels += labels_for(seed_candidates, evaluation.read_attacks(folder / "ground_truth.csv"))
    return fit_tree(candidates, labels)


def compare(train_seeds: list[int], test_seeds: list[int], work_dir: Path,
            benign_count: int = 720, skip=()) -> tuple[DecisionTreeClassifier, list[dict]]:
    """Train on train_seeds, then score R1+R2 and the tree on each test seed.
    skip leaves scenarios out of the training data only; test data is always complete."""
    tree = train(train_seeds, work_dir, benign_count, skip)
    rows = []
    for seed in test_seeds:
        folder = generate(seed, work_dir / f"seed{seed}", benign_count)
        events = read_logs(folder)
        truth = folder / "ground_truth.csv"

        started = time.perf_counter()
        rule_alerts = run_rules(events)
        rule_seconds = time.perf_counter() - started

        started = time.perf_counter()
        tree_alerts = detect(tree, events)
        tree_seconds = time.perf_counter() - started

        for name, alerts, seconds in (("R1+R2", rule_alerts, rule_seconds), ("DT", tree_alerts, tree_seconds)):
            accuracy = evaluation.login_level(alerts, events, truth)["accuracy"]  # per login; score() has no TN
            rows.append({"detector": name, "seed": seed, "seconds": seconds, "accuracy": accuracy,
                         **evaluation.score(alerts, truth)})
    return tree, rows


def leave_one_out(train_seeds: list[int], test_seeds: list[int], work_dir: Path,
                  benign_count: int = 720) -> list[dict]:
    """Train once with every scenario, then once without each attack scenario, and
    report the tree's mean recall and F1 on the complete test seeds. A big recall drop
    means the tree only catches attack types it has already seen."""
    rows = []
    for left_out in ["none"] + ATTACK_SCENARIOS:
        skip = () if left_out == "none" else (left_out,)
        _tree, scored = compare(train_seeds, test_seeds, work_dir, benign_count, skip)
        recalls = []
        f1s = []
        for row in scored:
            if row["detector"] == "DT":
                recalls.append(row["recall"])
                f1s.append(row["f1"])
        rows.append({"left_out": left_out, "recall": sum(recalls) / len(recalls),
                     "f1": sum(f1s) / len(f1s)})
    return rows


def shap_values(tree: DecisionTreeClassifier, rows: list[list[int]]):
    """SHAP value of every feature for every login, towards the 'attack' class (1).
    A positive value means that feature pushed the login towards being flagged."""
    explanation = shap.TreeExplainer(tree)(np.array(rows))
    return explanation.values[:, :, 1]  # shape: (logins, features, classes) -> attack class only


def shap_importance(tree: DecisionTreeClassifier, rows: list[list[int]]) -> list[tuple[str, float]]:
    """Which features matter most overall: mean absolute SHAP value per feature, largest first."""
    values = shap_values(tree, rows)
    ranking = []
    for column, name in enumerate(FEATURES):
        ranking.append((name, float(np.abs(values[:, column]).mean())))
    ranking.sort(key=lambda item: item[1], reverse=True)
    return ranking


def shap_reason(tree: DecisionTreeClassifier, row: list[int], top: int = 2) -> str:
    """Why one login was scored as it was: the features that pushed it most, with their values."""
    values = shap_values(tree, [row])[0]
    order = sorted(range(len(FEATURES)), key=lambda column: abs(values[column]), reverse=True)
    parts = []
    for column in order[:top]:
        parts.append(f"{FEATURES[column]}={row[column]} ({values[column]:+.2f})")
    return "SHAP: " + ", ".join(parts)


def format_table(rows: list[dict]) -> str:
    lines = ["detector  seed   TP  FP  FN  precision  recall    F1  accuracy  seconds"]
    for row in rows:
        lines.append(f"{row['detector']:<8}{row['seed']:>6}{row['tp']:>5}{row['fp']:>4}{row['fn']:>4}"
                     f"{row['precision']:>11.2f}{row['recall']:>8.2f}{row['f1']:>6.2f}{row['accuracy']:>10.2f}"
                     f"{row['seconds']:>9.3f}")
    return "\n".join(lines)


def main() -> None:
    if sys.argv[1:] == ["shap"]:
        with tempfile.TemporaryDirectory() as folder:
            tree = train(TRAIN_SEEDS, Path(folder), 720)
            rows = []
            for seed in TEST_SEEDS:
                rows += feature_rows(build_candidates(read_logs(generate(seed, Path(folder) / f"test{seed}", 720))))
        print(f"SHAP feature importance on held-out seeds {TEST_SEEDS} (mean |SHAP| towards 'attack'):")
        for name, value in shap_importance(tree, rows):
            print(f"  {name:<28}{value:.3f}")
        flagged = [row for row in rows if tree.predict(np.array([row]))[0] == 1]
        print(f"Examples, 3 of {len(flagged)} flagged logins:")
        for row in flagged[:3]:
            print("  " + shap_reason(tree, row))
        return
    if sys.argv[1:] == ["loso"]:
        with tempfile.TemporaryDirectory() as folder:
            rows = leave_one_out(TRAIN_SEEDS, TEST_SEEDS, Path(folder))
        print(f"Leave one scenario out: trained on seeds {TRAIN_SEEDS} without it, "
              f"tested on complete seeds {TEST_SEEDS}. DT means:")
        print("left out                          recall    F1")
        for row in rows:
            print(f"{row['left_out']:<32}{row['recall']:>8.2f}{row['f1']:>6.2f}")
        return
    with tempfile.TemporaryDirectory() as folder:
        tree, rows = compare(TRAIN_SEEDS, TEST_SEEDS, Path(folder))
    print(f"Decision tree trained on seeds {TRAIN_SEEDS}:")
    print(export_text(tree, feature_names=list(FEATURES)))
    print(f"Held-out seeds {TEST_SEEDS}. Alerts are indicators requiring analyst review.")
    print(format_table(rows))


if __name__ == "__main__":
    main()
