# LogSight team log

How to read this file:
- **Current state** is rewritten at every update: what is left for each member right now.
- **Change log** only grows, newest entry first. Each entry has the date and time (Egypt), and for every change: what changed, from what, to what, and why.

---

## Current state (updated Wed 16 Dec 2026, 16:36)

| Checkpoint | Date |
|---|---|
| Feature freeze | Sun 20 Dec |
| Experiments and results | Thu 24 Dec |
| Code freeze | Mon 28 Dec |
| Team submission target | Thu 31 Dec |
| Final deadline (still "proposed") | Fri 1 Jan 2027, 23:59 |

| Member | Module | Done | Left |
|---|---|---|---|
| M1 Aly Ghoneim | `schema.py`, `generators/`, `cli.py`, `tree_detector.py` | Generator hard cases (committed locally on `m1/hard-cases`). Decision tree trained on seeds 1-3 and compared with R1+R2 on held-out seeds 101-103 (on `m1/decision-tree`, not committed). | Add `ai_use_log.md` lines and open PRs for both branches. SHAP explanations. Leave-one-scenario-out test (train without one attack type, test on it). |
| M2 Abdallah Elbadrawy | `ingestion/`, `storage.py` | Loaders and storage merged (PR #4). | Not yet updated. |
| M3 Abdullah Eissa | `rules.py`, `export.py` | R1 and R2 rules on `main`. | `export_alerts_csv` in `export.py` is still a stub. |
| M4 Marwan Rasim Ali | `evaluation.py`, `dashboard/` | Scoring (`score`, `metrics`) merged (PR #3). | `measure_latency` and `sweep` in `evaluation.py` are still stubs. `dashboard/app.py` has only its docstring. |

Team-wide open items:
- Agree on the new dependencies: `scikit-learn` (added to `requirements.txt` on `m1/decision-tree`) and `shap` (planned).
- Instructor asked for "a firewall implementation"; the brief bans production blocking. Confirm with the instructor what she means before any code.

---

## Change log

### Wed 16 Dec 2026, 16:36: log created, catching up from the 15 Dec presentation

| What changed | From | To | Why |
|---|---|---|---|
| This log | Status spread over `STATUS_2026-12-14.md` and `TEAM_ACTIONS.md` (one-day snapshots) | One running log | One place to see what is left and what changed since last time. |
| Detection approach | Hand-written rules R1 and R2 only | Rules kept, plus a decision tree (`DT`) scored against them with the same scorer | Instructor feedback on 15 Dec; the brief asks to "benchmark software against baseline". |
| Explainability plan | Rule reason strings only | Each `DT` alert shows its tree path; SHAP planned for overall feature importance. No LIME. | Instructor asked for explainable AI (SHAP, LIME). For a tree, LIME adds little over SHAP. |
| Tree inputs | n/a | Counts and timings only: no usernames, IPs or ports | The generator assigns those per scenario, so a tree using them would learn the generator, not attacks. |
| Training labels rule (`CLAUDE.md`) | Only `evaluation.py` reads `ground_truth.csv` | Same, plus: the tree gets training labels only through `evaluation.read_attacks`, for seeds 1-3 | Training needs labels; detection still never sees them. |
| Generator | 40 easy attacks, results 40/40 | Plus 4 hard cases, 10 each (committed `82f6a61` on `m1/hard-cases`) | 40/40 only happened because data and rules were designed together. |
| Results on held-out seeds 101-103 (means) | R1+R2: P 0.66, R 0.68, F1 0.67, 0.04 s | DT: P 0.89, R 0.83, F1 0.86, 0.08 s | First run of `python -m logsight.tree_detector`. Caveat: train and test come from the same generator, so this is a best case. |
| Firewall work | Firewall log is read and used by R2 | Open question for the instructor | She asked for "a real firewall"; the brief bans production blocking. |
