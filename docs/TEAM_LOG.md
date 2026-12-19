# LogSight team log

How to read this file:
- **Current state** is rewritten at every update: what is left for each member right now.
- **Change log** only grows, newest entry first. Each entry has the date and time (Egypt), and for every change: what changed, from what, to what, and why.

---

## Current state (updated Sat 19 Dec 2026, 13:01)

| Checkpoint | Date |
|---|---|
| Feature freeze | Sun 20 Dec |
| Experiments and results | Thu 24 Dec |
| Code freeze | Mon 28 Dec |
| Team submission target | Thu 31 Dec |
| Final deadline (still "proposed") | Fri 1 Jan 2027, 23:59 |

| Member | Module | Done | Left |
|---|---|---|---|
| M1 Aly Ghoneim | `schema.py`, `generators/`, `cli.py`, `tree_detector.py` | Generator hard cases (committed locally on `m1/hard-cases`). Decision tree trained on seeds 1-3 and compared with R1+R2 on held-out seeds 101-103 (on `m1/decision-tree`, not committed). Team log (PR #6, open). | Add `ai_use_log.md` lines; push `m1/hard-cases` and `m1/decision-tree` and open their PRs. Test coverage of at least 80% and the README setup section (plan, 16-20 Dec). SHAP explanations. Leave-one-scenario-out test. 3 papers, plus the decision-tree and explainable-AI sources. Ask the instructor what "a real firewall" means. |
| M2 Abdallah Elbadrawy | `ingestion/`, `storage.py` | Loaders and storage merged (PR #4). | Round-trip test: alerts saved with their matched event IDs in `alert_events` load back intact. Edge cases: empty file, missing CSV columns, byte-order mark, invalid username. Save 50k events in a few seconds. 3 papers. |
| M3 Abdullah Eissa | `rules.py`, `export.py` | R1 and R2 rules merged (PR #2). Presentation merged (PR #5). | `export_alerts_csv` in `export.py` (still a stub; the dashboard's export button needs it before the freeze). Brief test 5: every alert's matched events exist. Write the two edge-case decisions (window boundary, two successes after one brute force) into the data dictionary. 3 papers. |
| M4 Marwan Rasim Ali | `evaluation.py`, `dashboard/` | Scoring (`score`, `metrics`) merged (PR #3). | Dashboard, due 20 Dec (`dashboard/app.py` has only its docstring). `sweep` and `measure_latency` (still stubs; due 21-24 Dec). Create `docs/experiment_log.md`. 3 papers. |

"Left" lists what is not on GitHub yet. Work on someone's own laptop that has not been pushed does not show here.

Team-wide open items:
- References: 0 of 12 papers. `docs/related_work.md` does not exist yet; due 20 Dec. Each entry: title, authors, year, DOI, two sentences in your own words, and only papers you opened and read.
- New reference topic with no owner yet: decision trees for intrusion detection, and SHAP / explainable AI. Proposed owner: Aly.
- Agree on the new dependencies: `scikit-learn` (added to `requirements.txt` on `m1/decision-tree`) and `shap` (planned).
- Instructor asked for "a firewall implementation"; the brief bans production blocking. Confirm with the instructor what she means before any code.

---

## Change log

### Sat 19 Dec 2026, 13:01: what is needed from whom before the feature freeze

| What changed | From | To | Why |
|---|---|---|---|
| Aly's "Left" | PRs, SHAP, leave-one-scenario-out test | Same, plus test coverage, README setup, papers and the firewall question | Added the 16-20 Dec tasks from `MEMBER_PLANS.md` and the open instructor question. |
| Abdallah's "Left" | Not yet updated | Round-trip test, four edge cases, 50k-event speed test, 3 papers | His 15-20 Dec tasks in `MEMBER_PLANS.md`; none is on GitHub yet. |
| Abdullah's "Left" | `export_alerts_csv` stub | Same, plus brief test 5, the two edge-case decisions, 3 papers | His 15-20 Dec tasks in `MEMBER_PLANS.md`. Export comes first because the dashboard's export button uses it. |
| Marwan's "Left" | Dashboard, `sweep` and `measure_latency` stubs | Same, with due dates, plus `docs/experiment_log.md` and 3 papers | His 15-24 Dec tasks in `MEMBER_PLANS.md`. The dashboard is the largest piece still missing before the freeze. |
| References | Not tracked here | 0 of 12, with a new decision-tree and explainable-AI topic (proposed owner: Aly) | `docs/related_work.md` is due 20 Dec and does not exist yet. The instructor's feedback adds a topic no member's list covers. |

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
