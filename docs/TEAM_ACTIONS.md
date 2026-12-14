# LogSight: what each member does today, and until the end

Written Mon 14 Dec 2026, 13:35. Presentation scripts are in `docs/STATUS_2026-12-14.md`.

| Deadline | When |
|---|---|
| **Moodle upload: repo link and progress report PDF** | **Today, 17:00** (Aly uploads by 16:45) |
| **Presentation and individual evaluation, 5 min, mandatory** | **Tue 15 Dec, 13:30** |
| Feature freeze | Sun 20 Dec |
| Code freeze | Mon 28 Dec |
| Final submission | Thu 31 Dec (official date 1 Jan, 23:59, unconfirmed) |

## Today's goal: a working core by 16:15

Today we turn the design into a **running mini-SIEM**: both logs loaded, stored, checked by both rules,
alerts printed with their original log lines, and a data-quality summary. That meets 6 of the brief's 7
required functions (all but filters and export) and lifts the project from about 12% to about 50%.

Every module's function names and inputs are already fixed in the stub files. **Keep them exactly as they
are**, because the command-line tool calls them. Each of you has Claude Pro: paste your task card from the
appendix of `docs/PROJECT_PLAN.md` into Claude Code and build only your own module.

**Why everyone builds their own part:** tomorrow is an *individual* evaluation, and the Git history is marked
per member. If Aly writes your module, you can't defend it and it doesn't count as yours.

---

## Part 1: right now (13:45 to 16:45)

### Timeline for everyone

| Time | What |
|---|---|
| 13:45 | Everyone online in the group chat. Say "starting". |
| 13:45–14:00 | Setup (below). Run the tests; you should see **12 passed**. |
| 14:00–15:45 | Build your module with Claude Code: tests first, then the code. |
| **15:45** | **Push your branch and open a pull request, finished or not.** |
| 15:45–16:00 | Quick review of your partner's pull request (pairs below), 10 minutes. |
| 16:00–16:15 | Aly merges and runs the whole pipeline on the sample logs. |
| 16:15–16:30 | Aly and Claude update the progress report to match what actually works. |
| **16:45** | **Aly uploads on Moodle.** |

### Setup (15 minutes, Windows)

```
git clone https://github.com/aly-ghonaim/logsight.git
cd logsight
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m pytest
git config user.name "Your Name"
git config user.email "your-github-email"
git checkout -b <your branch>
claude
```
Then paste your task card. If setup fails, post the error in the chat immediately.

### Abdallah: loaders and storage (branch `m2/loaders`)

The most important module today: nothing runs without it.

| Order | Function | Done when |
|---|---|---|
| 1 | `load_ssh` in `logsight/ingestion/ssh_loader.py` | `data/samples/ssh_sample.log` gives 9 events and 1 issue (the "Connection closed" line). The `bob` line has an invalid IP, so it is an event *and* an issue. |
| 2 | `load_firewall` in `logsight/ingestion/firewall_loader.py` | `data/samples/firewall_sample.csv` gives issues for `not-a-time` and `dropped`. |
| 3 | `save` and `load_events` in `logsight/storage.py` | What you save comes back the same. Use `?` placeholders in SQL, never string formatting. |
| 4 | `quality_summary` | Returns lines read, events created, lines skipped, issues by field and problem. |
| 5 | `save_alerts`, `load_alerts` | Alerts and their matched event IDs come back the same. |

If short on time, stop after step 4 and push. Steps 1–4 are what the pipeline needs; step 5 can follow tonight.
Read data dictionary sections 1 to 5 for every format detail.

### Abdullah: detection rules (branch `m3/rules`)

| Order | Function | Done when |
|---|---|---|
| 1 | `rule_brute_force` (R1) | `brute_force_then_success()` in `tests/fixtures.py` gives exactly 1 alert listing all 6 events; `failures_outside_window()` gives none. |
| 2 | `rule_denied_then_login` (R2) | `denied_then_login()` gives exactly 1 alert. |
| 3 | `run_rules` | Runs both rules; severity follows the table in data dictionary section 8, including the +20 bonus. |
| 4 | Reason strings | Each one says in plain English why it fired and ends with "indicator requiring analyst review". |

Skip events where `is_complete()` is False. Compare usernames case-insensitively. Use plain `for` loops, no
pandas. `export.py` is not needed today. Read data dictionary sections 6 to 8.

### Marwan: evaluation scoring (branch `m4/evaluation`)

| Order | Task | Done when |
|---|---|---|
| 0 | **Accept the GitHub invite** at github.com/aly-ghonaim/logsight/invitations | You can push. If the invite has expired, fork the repo and open the pull request from your fork. |
| 1 | `score()` in `logsight/evaluation.py` | With a small hand-written `ground_truth.csv`: 1 detected attack, 1 missed, 1 false-positive alert gives tp=1, fn=1, fp=1. |
| 2 | Two alerts on one attack | Counts as 1 true positive, not a false positive. |
| 3 | No alerts at all | Does not crash dividing by zero; write the choice in a comment. |

Read data dictionary section 9. `measure_latency`, `sweep` and the dashboard come later.

### Aly: team lead

| Time | Task |
|---|---|
| Now | Send the chat message that points everyone to this file. |
| 13:45–14:15 | Write the 4 "Pending" AI-use log entries in your own words; commit and push `cli.py` on `m1/cli`; open its pull request. |
| 14:15–15:45 | Answer questions in the chat. Read every PR as it arrives. Draft the slides. |
| **14:30** | **Check-in.** Anyone silent or stuck on setup? Decide then: wait, or reassign that module for today (see below). |
| 15:45–16:15 | Merge the pull requests (CLI first, then loaders, rules, evaluation). Run the full pipeline. Fix wiring problems only in your own files. |
| 16:15–16:30 | Claude regenerates the report from the real state. Read it once. |
| **16:45** | **Upload the PDF and the repo link on Moodle.** Screenshot the confirmation. |

**If a member doesn't respond by 14:30:** their module stays a stub for today and the report says so
honestly. Writing it for them is a team decision with a cost: it must be declared in `CONTRIBUTIONS.md`,
and that member then has nothing of their own to present tomorrow.

### Review pairs (10 minutes each, 15:45–16:00)

| Author | Reviewer | Check |
|---|---|---|
| Abdallah | Abdullah | Do the events have the fields the rules need? |
| Abdullah | Marwan | Do the alerts carry `matched_event_ids`? |
| Marwan | Aly | Does `score()` match data dictionary section 9? |
| Aly | Abdallah | Does the CLI call the loaders and storage correctly? |

Approve if the tests pass and you can explain the code in one sentence. Leave longer comments for tomorrow.

---

## Part 2: tonight and tomorrow morning (the presentation)

| Who | Task | By |
|---|---|---|
| Aly | Slides: 4 to 6, three parts: core idea (1 min), innovation and planned additions (2 min), roles (2 min) | 21:00 |
| Everyone | Learn your 30-second role script (`docs/STATUS_2026-12-14.md`), in your own words | 22:00 |
| Everyone | Timed rehearsal by call; cut anything over 5 minutes | 22:00 |
| Everyone | Prepare one question about your own module (list below) | Tomorrow morning |
| Everyone | Arrive by 13:15; attendance is mandatory | Tue 13:15 |

| Member | Likely question |
|---|---|
| Aly | Why is the ground truth in a separate file? How do you avoid tuning on the test data? |
| Abdallah | What happens to a log line you can't parse? Why convert everything to UTC? |
| Abdullah | Why 5 failures in 5 minutes? Why must the firewall denial come before the login? |
| Marwan | What do precision and recall mean for our alerts? Why score per attack, not per event? |

---

## Part 3: the long run (15 Dec to 31 Dec)

### Tue 15 Dec, after the presentation
- Everyone writes down the feedback within the hour; Aly adds it here and adjusts the plan that evening.

### 15–20 Dec: finish every feature (feature freeze Sun 20 Dec)

**Abdallah**
- [ ] Finish whatever was cut today (`save_alerts`, `load_alerts`).
- [ ] Edge cases, one test each: empty file, missing CSV column, byte-order mark, invalid username.
- [ ] Speed: save 50,000 events in a few seconds with `executemany`.
- [ ] 3 peer-reviewed papers on log parsing and normalisation, in `docs/related_work.md`.

**Abdullah**
- [ ] `export_alerts_csv`: each alert with its supporting raw log lines.
- [ ] Decide and test two edge cases, and write the answers in the data dictionary:
      does an event exactly on the window edge count? One alert or two when two successes follow one brute force?
- [ ] Rule parameters (N, W) passed through cleanly for Marwan's threshold sweep.
- [ ] 3 papers on brute-force detection and event correlation.

**Marwan**
- [ ] Streamlit dashboard, reading only the SQLite file:
  - event volume over time, alert totals, severity breakdown;
  - search and filters;
  - click an alert to see its raw log lines;
  - the data-quality summary, and an export button using Abdullah's `export.py`.
- [ ] Every alert labelled "indicator requiring analyst review".
- [ ] `measure_latency(sizes)`.
- [ ] 3 papers on evaluating detection systems.

**Aly**
- [ ] Merge each pull request after review; keep `main` passing.
- [ ] Test coverage of 80% or more (`pytest --cov=logsight`).
- [ ] Full README: setup from a clean machine, how to run the CLI and the dashboard.
- [ ] Email the module team: confirm the final date, and what is graded on 1 Jan.
- [ ] 3 papers on SIEM architecture and synthetic security data.

### 21–24 Dec: evaluate and document

| Who | Task |
|---|---|
| Marwan, with Abdullah | Threshold sweep, N from 3 to 10 and W from 1 to 15 minutes, on seeds 1 to 3 only. Choose N and W, then freeze them. |
| Marwan | **One** run on held-out seeds 101 to 103. Latency at 1k, 10k and 50k events, median of 5 runs. Write it all in `docs/experiment_log.md`, with the machine's spec. |
| Abdallah | `docs/user_guide.md` |
| Abdullah | `docs/architecture.md`, with a diagram |
| Aly | Clean-install test of the README on Abdullah's laptop; freeze the data dictionary as v1.0 |

### 25–30 Dec: final report in research-paper format

| Section | Owner |
|---|---|
| Introduction, problem, contribution, ethics, data and generator method | Aly |
| Related work (12 papers) | Everyone; Aly merges |
| Pipeline and normalisation method, reproducibility | Abdallah |
| Detection logic, discussion, false positives, limitations | Abdullah |
| Experiments, results, figures | Marwan |

- **28 Dec:** code freeze, bug fixes only, through pull requests.
- **29 Dec:**
  - Aly edits the whole report and checks every reference opens.
  - Marwan checks every number against the experiment log.
- **30 Dec:**
  - Final slides (Abdullah and Marwan).
  - Cross-explain rehearsal: each member explains another member's module.
- **31 Dec:** Aly submits.

### Semester 2 (from the lecturer's email)
The report does not need to be publication-ready now. In semester 2 we improve it toward a conference or
journal submission. Likely steps: test on a public log dataset (only with module approval), add a third
log source, and compare against an existing tool.

## If someone falls behind
Post it in the evening update. More than 2 days behind: Aly re-splits the work at the next checkpoint.
Nobody silently takes over another member's file.
