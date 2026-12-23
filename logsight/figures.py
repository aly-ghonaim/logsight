"""Paper figures, drawn from real runs of the detectors: python -m logsight.figures [folder]

Every number is computed here from the code, so a figure cannot drift from the results.
Writes PNG files to docs/figures (or the folder given) and prints the numbers behind them.
Takes about a minute.
"""
import statistics
import sys
import tempfile
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # write files only, never open a window
import matplotlib.pyplot as plt

from logsight import evaluation, tree_detector
from logsight.generators.generate import generate
from logsight.rules import (BOTH_RULES_BONUS, CRITICAL_FROM, HIGH_FROM, MEDIUM_FROM, R1_BASE,
                            R1_EXTRA_CAP, R2_BASE, R2_EXTRA_CAP, extra_points)

RULES_COLOUR = "#5B6775"
TREE_COLOUR = "#0E9E92"
BANDS = [(0, MEDIUM_FROM, "low", "#E8C547"), (MEDIUM_FROM, HIGH_FROM, "medium", "#F29A3A"),
         (HIGH_FROM, CRITICAL_FROM, "high", "#F0525A"), (CRITICAL_FROM, 100, "critical", "#D946A8")]
N, D = 5, 1  # rule defaults (data dictionary section 7)
BENIGN = 720  # the dataset size tree_detector uses


def r1_score(failures: int) -> int:
    return R1_BASE + extra_points(failures - N, R1_EXTRA_CAP)


def r2_score(denials: int) -> int:
    return R2_BASE + extra_points(denials - D, R2_EXTRA_CAP)


def save(fig, path: Path) -> None:
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def threat_score_figure(path: Path) -> None:
    """Score against evidence count for each rule, on the severity bands."""
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8), sharey=True)
    panels = [(axes[0], "R1: failed logins before the success", range(N, N + 7), r1_score),
              (axes[1], "R2: firewall denials before the success", range(D, D + 6), r2_score)]
    for ax, title, counts, rule in panels:
        for low, high, name, colour in BANDS:
            ax.axhspan(low, high, color=colour, alpha=0.18, lw=0)
            ax.text(counts[-1] + 0.4, (low + high) / 2, name, va="center", fontsize=8)
        ax.step(counts, [rule(c) for c in counts], where="mid", marker="o", color=RULES_COLOUR,
                label="this rule alone")
        ax.step(counts, [rule(c) + BOTH_RULES_BONUS for c in counts], where="mid", marker="o",
                color=TREE_COLOUR, label="R1 and R2 on the same login (+20)")
        ax.set(title=title, xlabel="events in the window", ylim=(0, 100), xlim=(counts[0] - 0.5, counts[-1] + 1.6))
        ax.set_xticks(list(counts))
    axes[0].set_ylabel("threat score")
    axes[0].legend(loc="lower right", fontsize=8)
    save(fig, path)


def rules_vs_tree_figure(rows: list[dict], silent_accuracy: float, path: Path) -> dict:
    """Mean precision, recall, F1 and per-login accuracy over the held-out seeds."""
    names = ["precision", "recall", "f1", "accuracy"]
    means = {d: [statistics.mean(r[n] for r in rows if r["detector"] == d) for n in names]
             for d in ("R1+R2", "DT")}
    fig, ax = plt.subplots(figsize=(7, 4))
    for offset, detector, colour, label in ((-0.2, "R1+R2", RULES_COLOUR, "Rules R1 + R2"),
                                            (0.2, "DT", TREE_COLOUR, "Decision tree")):
        bars = ax.bar([i + offset for i in range(4)], means[detector], width=0.38, color=colour, label=label)
        ax.bar_label(bars, fmt="%.2f", fontsize=8)
    ax.axhline(silent_accuracy, ls="--", lw=1, color="black")
    ax.text(2.6, silent_accuracy + 0.015, f"a detector that never alerts: {silent_accuracy:.2f}",
            ha="right", va="bottom", fontsize=8)
    ax.set_xticks(range(4), ["Precision", "Recall", "F1", "Accuracy\n(per login)"])
    ax.set(ylim=(0, 1.2), title="Held-out seeds 101-103 (mean)")
    ax.legend(loc="upper left", ncol=2, fontsize=8)
    save(fig, path)
    return means


def bar_figure(labels: list[str], values: list[float], colours: list[str], title: str, xlabel: str, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(7, 0.5 * len(labels) + 1.2))
    bars = ax.barh(labels, values, color=colours)
    ax.bar_label(bars, fmt="%.3f" if max(values) < 0.1 else "%.2f", fontsize=8, padding=3)
    ax.invert_yaxis()  # first item on top
    ax.set(title=title, xlabel=xlabel, xlim=(0, max(values) * 1.18))
    save(fig, path)


def sweep_figure(rows: list[dict], path: Path) -> None:
    fig, ax = plt.subplots(figsize=(7, 4))
    for name, colour in (("precision", RULES_COLOUR), ("recall", TREE_COLOUR), ("f1", "#F29A3A")):
        ax.plot([r["n"] for r in rows], [r[name] for r in rows], marker="o", color=colour,
                label="F1" if name == "f1" else name.capitalize())
    ax.axvline(N, ls="--", lw=1, color="black")
    ax.text(N + 0.1, 0.05, f"current default N = {N}", fontsize=8)
    ax.set(xlabel="N, failed logins needed (W = 5 min)", ylim=(0, 1.05),
           title=f"R1 + R2 threshold sweep, tuning seeds {evaluation.TUNING_SEEDS}")
    ax.legend(fontsize=8)
    save(fig, path)


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("docs/figures")
    out.mkdir(parents=True, exist_ok=True)
    threat_score_figure(out / "fig1_threat_score.png")
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        tree, rows = tree_detector.compare(tree_detector.TRAIN_SEEDS, tree_detector.TEST_SEEDS, work / "compare")
        silent, shap_rows = [], []
        for seed in tree_detector.TEST_SEEDS:
            data = generate(seed, work / f"test{seed}", BENIGN)
            events = tree_detector.read_logs(data)
            silent.append(evaluation.login_level([], events, data / "ground_truth.csv")["accuracy"])
            shap_rows += tree_detector.feature_rows(tree_detector.build_candidates(events))
        means = rules_vs_tree_figure(rows, statistics.mean(silent), out / "fig2_rules_vs_tree.png")

        loso = tree_detector.leave_one_out(tree_detector.TRAIN_SEEDS, tree_detector.TEST_SEEDS, work / "loso")
        bar_figure(["nothing hidden" if r["left_out"] == "none" else r["left_out"].removeprefix("attack_")
                    for r in loso], [r["recall"] for r in loso],
                   [TREE_COLOUR] + [RULES_COLOUR] * (len(loso) - 1),
                   "Tree recall when one attack type is hidden from training", "recall on held-out seeds",
                   out / "fig3_leave_one_out.png")

        importance = tree_detector.shap_importance(tree, shap_rows)
        bar_figure([name for name, _ in importance], [value for _, value in importance],
                   [TREE_COLOUR] * len(importance), "What the tree relies on (SHAP)",
                   "mean |SHAP value| towards 'attack'", out / "fig4_shap_importance.png")

        datasets = evaluation.load_datasets(evaluation.TUNING_SEEDS, work / "sweep")
        sweep = [evaluation.evaluate(n, 300, datasets) for n in evaluation.SWEEP_N]
        sweep_figure(sweep, out / "fig5_threshold_sweep.png")

    print(f"Figures written to {out}")
    print("Held-out means (precision, recall, F1, accuracy):")
    for detector, values in means.items():
        print(f"  {detector:<6}" + "".join(f"{v:>7.2f}" for v in values))
    print(f"  never alerting, accuracy {statistics.mean(silent):.3f}")
    print("Leave one out (recall): " + ", ".join(f"{r['left_out']} {r['recall']:.2f}" for r in loso))
    print("SHAP: " + ", ".join(f"{name} {value:.3f}" for name, value in importance))
    print("Sweep (N: P/R/F1): " + ", ".join(f"{r['n']}: {r['precision']:.2f}/{r['recall']:.2f}/{r['f1']:.2f}"
                                           for r in sweep))


if __name__ == "__main__":
    main()
