# LogSight team log

How to read this file:
- **Current state** is rewritten at every update: what is left for each member right now.
- **Change log** only grows, newest entry first. Each entry has the date and time (Egypt), and for every change: what changed, from what, to what, and why.

---

## Current state (updated Thu 31 Dec 2026, 17:52)

| Checkpoint | Date |
|---|---|
| Experiments and results | Thu 24 Dec (late: runs 1-3 recorded on 31 Dec) |
| Code freeze (features and code; the 20 Dec feature freeze was merged into it) | Mon 28 Dec (passed) |
| Presentation (unconfirmed) | Sat 2 or Sat 9 Jan 2027 |
| Final submission | Wed 13 Jan 2027 (time of day not confirmed) |

The paper is now one file, `docs/paper_draft.md`. `TODO (owner)` in it marks what each member still has to write.

`main` (31 Dec, 17:37): every PR is merged (#1-#25). 139 tests pass. No open pull requests. Held-out result for R1+R2 at N = 5, W = 300 s: precision 0.66, recall 0.68, F1 0.67; the decision tree on the same seeds: 0.89, 0.83, 0.86. Real FortiGate lab (`data/lab/`): R1 and R2 both detected on real FortiGate and OpenSSH logs, 0 false alerts.

| Member | Module | Done | Left |
|---|---|---|---|
| M1 Aly Ghoneim | `schema.py`, `generators/`, `cli.py`, `tree_detector.py` | Generator hard cases (PR #8). Decision tree trained on seeds 1-3 and compared with R1+R2 on held-out seeds 101-103, plus a leave-one-scenario-out test: leaving any attack type out of training drops the tree's recall from 0.83 to 0.57-0.68 (PR #9). README setup and usage section (PR #10). Dashboard look: dark analyst theme, a colour per severity and a Splunk-style panel layout (PR #12, on Marwan's dashboard). Critical severity band, 80 or above (PR #13). After the 23 Dec presentation: accuracy per login, 5 paper figures, a draft section with the metric formulas and the threat-score equation, and an 8-slide insert for the final presentation (PR #14). SHAP explanations for the tree (PR #9). Test coverage measured: 94% with all PRs merged. Team log (PR #6). Pushed Marwan's work for him (PR #7). Approved `scikit-learn`, `shap`, `pytest-cov` and `matplotlib`. Merged PRs #6-#14 into `main` (#15, 30 Dec) and filled the empty AI-use log cells (labelled as written by Claude at Aly's request). Merged #16-#19 (31 Dec). Built the FortiGate-VM 7.4.14 lab on his laptop and ran the two attacks; the result is in `data/lab/` and experiment log run 4 (#23). Fixed the SSH loader for `sshd-session` lines (#22). Merged #21. | In `docs/paper_draft.md`: rewrite the Claude drafts of the abstract, introduction (confirm the research question), data and generator section (4), decision-tree subsection (6.3), conclusion (11) and team AI-use declaration (12) in his own words. Read 3 papers, plus the decision-tree and explainable-AI sources (none listed yet). Rewrite his AI-use log rows in his own words. Edit the whole paper, make the PDF and submit by Wed 13 Jan. Optional: keep VMware snapshots of the lab for a demo. |
| M2 Badrawy | `ingestion/`, `storage.py` | Loaders and storage merged (PR #4). Fixed SQL text (PR #11, merged in #15). In PR #16: tests for empty files, missing CSV columns, byte-order mark, odd user names and saving 50,000 events; `docs/report_pipeline_normalisation.md`; `docs/engineering_report_ingestion.md`; `docs/user_guide.md`; 3 papers in `docs/related_work.md`. The alert round-trip test was already in `tests/test_storage.py`. In a separate PR: a loader for FortiGate traffic logs. #16 and #18 merged (31 Dec). His FortiGate loader read the real lab log with no changes (#23). | In `docs/paper_draft.md` section 5: add one paragraph on the FortiGate loader and the `sshd-session` change, and say which machine the storage-speed table was measured on (or re-measure on the same laptop as run 3). Know the `sshd-session` change to his SSH loader (#22) for the viva. Read the 3 papers and tick them. Read data dictionary sections 1-5 and sign off in `CONTRIBUTIONS.md`. Prepare the 6 viva questions in `docs/MEMBER_PLANS.md`. |
| M3 Eissa | `rules.py`, `export.py` | R1 and R2 rules merged (PR #2). Presentation merged (PR #5). In PR #17: `export_alerts_csv` (alerts with their evidence), brief test 5 (every alert's matched events exist) and edge-case tests in `tests/test_rules.py`, data dictionary sections 6, 7 and 10, `docs/architecture.md` and `docs/report_detection.md` (includes the threat-score equation), 3 suggested papers. #17 merged (31 Dec). Final held-out results in `docs/report_detection.md` and the FortiGate loader in `docs/architecture.md` (#21, merged 31 Dec). | In `docs/paper_draft.md`: rewrite sections 3 (architecture), 6.1-6.2 (rules and threat score) and 9 (discussion) in his own words, and write the notes for his 3 papers in section 2.2 after reading them. Rewrite his AI-use log rows for #17 and #21 in his own words (filled by Claude at Aly's request). Open, read and tick his 3 suggested papers. Be able to explain the critical band and why N stays 5. Present the threat-score slides. |
| M4 Marwan Rasim Ali | `evaluation.py`, `dashboard/` | Scoring (`score`, `metrics`) merged (PR #3). Dashboard with tests; `sweep`, `final_run`, `measure_latency`, `explain_errors`; `docs/experiment_log.md` (protocol, no runs yet); draft experiments section; `docs/related_work.md` with 3 drafted papers. All in PR #7 (written 14 Dec, handed to Aly, pushed by Aly under Marwan's name). 86 tests pass on `main` plus #7. All merged into `main` on 30 Dec (#15). Runs 1-3 recorded in `docs/experiment_log.md` on 31 Dec (run by Claude at Aly's request). | Check runs 1-3 in `docs/experiment_log.md` and be able to explain them: why N stays 5 although N = 4, W = 360 s scored better on tuning, and that every held-out error is one of the four hard cases. Know two changes to his code: `LATENCY_SIZES` starts at 2,000, and `login_level` (#14). Put the formulas, figures and run results into his experiments section: they are now in `docs/paper_draft.md` sections 7 and 8, so rewrite those in his own words and draw the latency figure (not drawn yet). Read his 3 papers and tick them. Rewrite his AI-use log rows in his own words. |

"Left" lists what is not on GitHub yet. Work on someone's own laptop that has not been pushed does not show here.

Team-wide open items:
- References: 0 of 12 papers ticked as read. 9 are listed in `docs/related_work.md` (Marwan 3, Badrawy 3 in #16, Eissa 3 in #17); Aly's 3 are missing. Only cite a paper you opened and read.
- New reference topic with no owner yet: decision trees for intrusion detection, and SHAP / explainable AI. Proposed owner: Aly.
- Dependencies: `scikit-learn`, `shap`, `pytest-cov` and `matplotlib` approved by Aly and merged.
- Firewall: the instructor's "firewall implementation" means a real Fortinet (FortiGate) firewall. Plan (22 Dec): Aly runs it on his laptop; Badrawy writes the code for it. The brief and `CLAUDE.md` still ban blocking and remediation, and the data rules still apply: logs used in the project must contain only synthetic traffic with RFC 5737 addresses, no real personal or network data.

---

## Change log

### Thu 31 Dec 2026, 17:52: one paper draft, new deadline

| What changed | From | To | Why |
|---|---|---|---|
| Final submission | Fri 1 Jan 2027, 23:59 (proposed) | Wed 13 Jan 2027 | Aly confirmed on 31 Dec that the submission is in 13 days. |
| Paper | Separate section files in `docs/` | One draft, `docs/paper_draft.md`, merged by Claude at Aly's request; each section names its source file and owner | One file to edit and turn into the PDF. Out-of-date text (no hard cases, 40 attacks, results pending, FortiGate untested) corrected from the experiment log and marked. |
| Everyone's "Left" | Report items per member | The paper sections each member still has to write or rewrite | Taken from the `TODO` marks in the draft. |

### Thu 31 Dec 2026, 17:37: Eissa's final results merged

| What changed | From | To | Why |
|---|---|---|---|
| Eissa's detection section | Results missing | Final held-out results and the FortiGate loader in the architecture (#21) | Numbers match experiment log runs 2 and 4. |
| AI-use log | Eissa's #21 row "Pending" | Filled, labelled as written by Claude at Aly's request | Eissa should still rewrite it. |

### Thu 31 Dec 2026, 17:30: real FortiGate lab

| What changed | From | To | Why |
|---|---|---|---|
| Firewall evidence | FortiGate loader tested only on a hand-written sample | Real FortiGate-VM 7.4.14 lab on Aly's laptop: R1 and R2 both fired on real logs, matching the answer key (`data/lab/`, experiment log run 4) | Instructor asked for a real Fortinet firewall. |
| SSH loader | Read only `sshd[pid]` lines | Also reads `sshd-session[pid]` (PR #22) | Kali 2025 / OpenSSH 9.8+ renamed the process; the lab log gave 0 events before the fix. Badrawy to know it for his viva. |

### Thu 31 Dec 2026, 16:10: last PRs merged, experiments run

| What changed | From | To | Why |
|---|---|---|---|
| Open PRs | #16, #17, #18, #19 | All merged; 138 tests pass | Aly approved them on 31 Dec. #18 came after the code freeze; Aly accepted it. |
| Experiments | Not run (due 24 Dec) | Sweep, held-out and latency recorded in `docs/experiment_log.md` | Run by Claude at Aly's request so the report has final numbers. |
| N and W | Open question (N = 4 or 5) | Kept at N = 5, W = 300 s | One day before submission; changing `rules.py` after the code freeze was too risky. N = 4, W = 360 s is future work. |
| AI-use log | Eissa's #17 row "Pending" | Filled, labelled as written by Claude at Aly's request | Every member should still rewrite his own rows. |

### Thu 31 Dec 2026, 15:20: everything merged, three new PRs

| What changed | From | To | Why |
|---|---|---|---|
| `main` | Unchanged since 15 Dec | PRs #6-#14 merged through #15 on 30 Dec; 110 tests pass | Nothing reached `main` for two weeks; the submission needs it. |
| Latency sizes | 1,000 / 10,000 / 50,000 | 2,000 / 10,000 / 50,000 | The hard cases add 1,135 fixed records, so a 1,000-record dataset can't be built. |
| AI-use log | "Pending" and "DRAFT" cells | Filled, labelled "Written by Claude at Aly's request (30 Dec)" | Aly asked for it before merging. Each member should still rewrite his own rows. |
| Eissa | Export still a stub | CSV export, evidence tests, architecture and detection drafts in #17 | Open, not merged. |
| Badrawy | Tests, report, guide, FortiGate code missing | #16 and #18 | Open, not merged. FortiGate loader not tried on a real log. |
| Experiments | Due Thu 24 Dec | Still not run | Marwan has pushed nothing since 23 Dec. |

### Wed 30 Dec 2026, 20:50: Badrawy's remaining work

| What changed | From | To | Why |
|---|---|---|---|
| Badrawy's "Left" | Round-trip test, edge cases, 50k save, Fortinet code, 3 papers | Read the papers, sign off the data dictionary, try a real FortiGate log | Tests and documents are in PR #16. |
| FortiGate logs | Nothing written, waiting for logs | `load_firewall` also reads FortiGate traffic logs (separate PR) | Written from Fortinet's log reference, with a hand-written sample. No real FortiGate log has been tried. |

### Wed 23 Dec 2026, 17:09: instructor comments from the 23 Dec presentation

| What changed | From | To | Why |
|---|---|---|---|
| Accuracy | Not computed: per-attack scoring has no true negatives | `evaluation.login_level` scores every successful login, so accuracy exists; rules 0.96, tree 0.98, never alerting 0.94 (PR #14) | Instructor asked for the accuracy formula. Shows why we judge on precision, recall and F1. |
| Formulas and threat score | Severity points only as a table in the data dictionary | Draft paper section with precision, recall, F1, accuracy and the threat-score equation, with worked examples (PR #14) | Instructor asked for the formulas and the threat-score equation. Marwan and Eissa adopt it in their own words. |
| Charts | None in the paper | `python -m logsight.figures` draws 5 figures from real runs; 8-slide insert with native charts for the final presentation (PR #14) | Instructor asked for charts and graphs. Aly approved `matplotlib`. |
| Threshold N | N = 5, never compared | Sweep on tuning seeds: N = 4 has the best F1 (0.79 vs 0.68) | Needs a team decision before the held-out run. |

### Tue 22 Dec 2026, 15:59: SHAP, coverage, draft AI-use wording

| What changed | From | To | Why |
|---|---|---|---|
| Dependencies | `shap` and `pytest-cov` not approved | Both approved and pinned in PR #9 | Aly's decision: SHAP answers the instructor's explainable-AI request; coverage is a planned check. |
| Explainability | Tree path only | Tree path plus SHAP: overall feature ranking and a per-login reason (PR #9) | Instructor asked for SHAP on 15 Dec. Top features: failures in 5 minutes, then firewall denials. |
| Test coverage | Not measured | 94% with every open PR merged; lowest file 84% | Plan target is 80%. 105 tests pass, 1 fails (Marwan's latency size test). |
| Aly's AI-use rows | "Pending" | Marked drafts written by Claude, for Aly to rewrite in his own words before merge | Aly asked for drafts to edit later. |

### Tue 22 Dec 2026, 15:28: dashboard look and critical severity

| What changed | From | To | Why |
|---|---|---|---|
| Dashboard look | Default Streamlit, light, filters in a sidebar | Dark analyst theme, one colour per severity (filled cells), filter bar on top, key-indicator strip, alerts beside the chart (PR #12, stacked on #7) | Aly asked for a professional SIEM look in the style of Splunk. Settings file plus layout changes; 87 tests pass. |
| Severity bands | low <40, medium 40-59, high 60+ | low <40, medium 40-59, high 60-79, critical 80+ (PR #13) | Aly's decision. With the rules alone, critical needs R1 at full strength and R2 on the same login. Tree alerts use the same bands. |
| Merge order | #7, #8, #9, #10, #11 | #7, #12, #8, #9, #10, #11, #13 | The dashboard in #7 alone would crash on a critical alert; #12 handles it. #12 and #13 together: 88 tests pass. |
| Reviews needed | n/a | Eissa reviews #13 (his `rules.py`); Marwan reads #12 (his `app.py`) | Both change code the owner must explain in his viva. |

### Tue 22 Dec 2026, 15:05: Badrawy's fixed-SQL change

| What changed | From | To | Why |
|---|---|---|---|
| Badrawy's "Done" | Loaders and storage (PR #4) | Same, plus fixed SQL text in `storage.py` and a test that fails on f-string SQL (PR #11) | He sent the two files to Aly; Aly pushed them under Badrawy's name. The new test fails on the old code and passes on the new; 60 tests pass. His "Left" list is unchanged. |

### Tue 22 Dec 2026, 14:03: Aly's tasks, library decisions, Fortinet plan

| What changed | From | To | Why |
|---|---|---|---|
| README | "Setup and usage instructions will be added" | Setup and usage section, every command run on `main` (PR #10) | Aly's task from the plan. |
| Leave-one-scenario-out test | Suggested, not built | Built in PR #9: DT recall 0.83 with every scenario; 0.57-0.68 with one attack type left out of training | Shows the tree mostly catches attack types it has seen; goes in the paper's threats to validity. |
| Dependencies | `scikit-learn` and `shap` to agree | `scikit-learn` approved; `shap` and `pytest-cov` not approved for now | Aly's decision as team leader. SHAP and coverage measurement wait. |
| Firewall plan | Real Fortinet firewall; what and who to agree | Aly runs it on his laptop; Badrawy writes the code for it | Aly's decision. Read-only, synthetic RFC 5737 traffic only. |

### Tue 22 Dec 2026, 13:55: member names and the firewall question

| What changed | From | To | Why |
|---|---|---|---|
| Member names in the current-state table | Abdallah Elbadrawy, Abdullah Eissa | Badrawy, Eissa | The two first names are too alike; the team uses the family names. Older entries below keep the old names. |
| Firewall question | Open: what does "a real firewall" mean? | A real Fortinet (FortiGate) firewall; what we build and the owner still to agree | Clarified on 22 Dec. Blocking and remediation stay out of scope. |

### Tue 22 Dec 2026, 13:48: hard cases, decision tree and Marwan's work pushed

| What changed | From | To | Why |
|---|---|---|---|
| Feature freeze | Sun 20 Dec | Merged into the code freeze, Mon 28 Dec | Team decision: one freeze date. Work due on 20 Dec (export, papers) now falls on 28 Dec. |
| Marwan's work | Zip dated 14 Dec, not on GitHub | PR #7, commit authored by Marwan, pushed by Aly | Marwan handed his files to Aly instead of pushing them himself. |
| Aly's hard cases and decision tree | Local only (`m1/hard-cases` committed, `m1/decision-tree` uncommitted) | PR #8 and PR #9 (stacked on #8), both rebased onto `main` | Pushed so the team can review them and so the 24 Dec experiments run on the same generator. |
| `ai_use_log.md` | No rows for this work | One row per PR (#7, #8, #9) with "Pending" in the student's-words column | Each student writes that column himself before his PR is merged. |
| Marwan's "Left" | Push the work; fix the hard-coded 40 in `tests/test_evaluation.py` | Both removed; new item: latency dataset sizes | Pushed in #7. The 40 fix in #8 merges cleanly onto his test. Merging #7 with #8 showed a new clash: 1,135 fixed records per dataset, so no 1,000-record latency dataset. |
| Tests | 72 on `m1/decision-tree`; 86 on `main` plus Marwan's zip | #7, #8 and #9 merged together: 98 pass, 1 fails (the latency size test) | Checked by merging all three in a scratch copy before pushing. |

### Tue 22 Dec 2026, 10:48: Marwan's unpushed work

| What changed | From | To | Why |
|---|---|---|---|
| Marwan's "Done" | Scoring merged (PR #3) | Same, plus the dashboard, `sweep`, `final_run`, `measure_latency`, the experiment log and a draft experiments section, written but not pushed | Found in his zip dated 14 Dec. With current `main` its 86 tests pass. |
| Marwan's "Left" | Dashboard, `sweep` and `measure_latency` stubs, experiment log, 3 papers | Push the work as a PR; read and rewrite the 3 paper notes; fix the hard-coded 40 in `tests/test_evaluation.py`; record the three runs | Most of the code exists already; what's missing is getting it onto GitHub and the measured results. |
| References | 0 of 12 | 0 of 12 on GitHub; 3 drafted by Marwan, not yet read | Drafts count only after he reads each paper and writes the note in his own words. |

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
