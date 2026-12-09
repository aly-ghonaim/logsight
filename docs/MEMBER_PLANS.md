# LogSight: what each member does, day by day

This expands `docs/PROJECT_PLAN.md` into a personal plan for each member. Your
paste-ready Claude task card is in the appendix of `PROJECT_PLAN.md`.

## Key dates (everyone)

| Date | Checkpoint |
|---|---|
| Wed 9 Dec | Kickoff: clone, set up, 12 tests pass, read the data dictionary |
| **Sat 12 Dec, 22:00** | Your first pull request is open and passing tests |
| Sun 13 Dec | Aly merges and runs everything end to end; tag `v0.1-progress` |
| **Mon 14 Dec, 17:00** | Progress submission (Aly submits by 12:00) |
| Tue 15 Dec | Read marker feedback; adjust this plan |
| **Sun 20 Dec** | Feature freeze: no new features after this |
| Thu 24 Dec | Final results recorded in `docs/experiment_log.md` |
| **Mon 28 Dec** | Code freeze: bug fixes only, via pull request |
| **Thu 31 Dec** | Submit everything (one day before the 1 Jan deadline) |
| 2 or 9 Jan | Presentation and individual viva |

## Rules for everyone

- Work on your own branch, never on `main`. Aly merges.
- Tests first: write the test, watch it fail, then make it pass. Run
  `python -m pytest` before every push.
- After Claude writes a function, ask it to explain the function as if you're in your
  viva. If you can't explain a line, don't push it.
- Every pull request adds 3 to 5 lines to `docs/ai_use_log.md` in your own words:
  what Claude helped with, and how you checked it.
- Each evening, post one line in the group chat: **done / next / blocked**.
- Stuck for more than 2 hours? Say so in the chat. Don't silently change someone
  else's file.
- Related work: find and **read** 3 peer-reviewed papers on your topic (below) by
  20 Dec. Save the title, authors, year, DOI and two sentences in your own words in
  `docs/related_work.md`. Never use a reference Claude gives you without opening it.

### Who reviews whose pull request

Each reviewer uses the author's output, so they have a reason to understand it.

| Author | Reviewer | Why |
|---|---|---|
| Abdallah (loaders, storage) | Abdullah | The rules consume the events the loaders produce |
| Abdullah (rules, export) | Marwan | Evaluation scores the alerts the rules produce |
| Marwan (evaluation, dashboard) | Aly | Aly owns integration |
| Aly (CLI, generator) | Abdallah | The CLI calls the loaders and storage |

---

## Member 1: Aly Ghoneim (team lead)

**Owns:** `schema.py`, `generators/`, `cli.py`, integration, merges, submission.
**Paper:** introduction, problem and contribution, ethics, data and generator
methodology, final edit of the whole paper.
**Related-work topic:** SIEM architecture, and synthetic data for evaluating security tools.

| Dates | Task | Done when |
|---|---|---|
| 9 Dec | Kickoff. Post the team message, confirm everyone reaches 12 passing tests | 4 green setups |
| 10–12 Dec | `cli.py` on `m1/cli`: argparse, `run --ssh --firewall --db`, prints the quality summary, then each alert with its reason and raw records | CLI test passes using the fixtures |
| 10–12 Dec | Review and merge pull requests as they come in | — |
| 13 Dec | Merge everything, run on `data/samples/`, fix integration bugs, tag `v0.1-progress` | Prints 1 R1 alert (`deploy`, 192.0.2.45) and 1 R2 alert |
| 13 Dec | Progress report draft with Claude, from the real repo state | Every claim matches a file, a test or CLI output |
| 14 Dec | Submit the PDF and repo link on Moodle by 12:00 | Moodle shows "submitted" |
| 15 Dec | Read the feedback; update this plan; confirm the deadline and the paper's date with the module team | Plan updated in the repo |
| 16–20 Dec | Coverage at or above 80% (`pytest --cov=logsight`); triage bugs; full README setup section | Coverage report saved |
| 21–24 Dec | Clean-install test of the README on **Abdullah's** laptop; freeze the data dictionary as v1.0 | A fresh clone runs following only the README |
| 25–28 Dec | Paper: introduction, objectives, contribution, ethics statement, data and generator methodology. Engineering report: assemble everyone's sections | Draft in the repo |
| 29–30 Dec | Edit the whole paper; check every reference opens; AI-use declaration; finish `CONTRIBUTIONS.md` | — |
| 31 Dec | Build the submission zip and submit | — |

**Viva questions to prepare:**
- Why is `event_id` built from the source and line number instead of being random?
- Why does the ground truth live in a separate file, and what would go wrong if the rules could read it?
- Why are all timestamps UTC, and where does the syslog year come from?
- Why only RFC 5737 IP addresses?
- How do the seeds give us a held-out test set?
- Walk through what happens when the CLI runs, from file to printed alert.

---

## Member 2: Abdallah Elbadrawy

**Owns:** `ingestion/ssh_loader.py`, `ingestion/firewall_loader.py`, `storage.py`,
the data-quality summary.
**Paper:** pipeline and normalisation methodology, reproducibility, data-quality limitations.
**Related-work topic:** log parsing and normalisation, and common event schemas.
**Data dictionary sections:** 1 to 5.

| Dates | Task | Done when |
|---|---|---|
| 9 Dec | Set up; read data dictionary sections 1 to 5; sign off in `CONTRIBUTIONS.md` | — |
| 10 Dec | `load_ssh` on `m2/loaders`: parse the syslog format; the space-padded day; invalid IPs via `ipaddress`; unrecognised lines become an `IngestIssue` and no event | `ssh_sample.log` gives 9 events and 1 issue for the "Connection closed" line |
| 11 Dec | `load_firewall` with the `csv` module | `firewall_sample.csv` gives issues for `not-a-time` and `dropped` |
| 11–12 Dec | `storage.py` with stdlib `sqlite3`: tables `events`, `ingest_issues`, `alerts`, `alert_events`; `quality_summary` returns the counts from section 5. Use `?` placeholders in every query, never string formatting | Save then load returns the same events |
| 12 Dec, 22:00 | Pull request open (brief tests **1, 2 and 6**) | Tests green |
| 15 Dec | Support brief test 5: alerts are saved with their matched event IDs in `alert_events` and load back intact | Round-trip test passes |
| 16–20 Dec | Edge cases: empty file, missing CSV columns, a file with a byte-order mark, an invalid username. Speed: save 50k events with `executemany` in a few seconds | One test per edge case |
| 21–24 Dec | User guide: how to run it, and how to read the quality summary | `docs/user_guide.md` |
| 25–28 Dec | Paper methodology (pipeline, normalisation, reproducibility). Engineering report section on ingestion and storage, including data-quality and visibility limits | Drafts in the repo |
| 29–30 Dec | Review the engineering report; cross-explain rehearsal (explain Abdullah's rules) | — |

**Viva questions to prepare:**
- Why do we flag a record with a missing field instead of dropping it?
- Why keep `raw_record` when we already parsed the line?
- Syslog has no year. How do we get one, and what breaks over New Year?
- Why use `?` placeholders in SQL instead of building the query as a string?
- What happens if a line comes in a format we've never seen?
- What exactly does the quality summary count?

---

## Member 3: Abdullah Eissa

**Owns:** `rules.py` (R1, R2, severity, reason strings), `export.py`.
**Paper:** detection logic, discussion, false positives and limitations.
**Related-work topic:** brute-force detection, event correlation, and alert fatigue
and false positives.
**Data dictionary sections:** 6 to 8.

| Dates | Task | Done when |
|---|---|---|
| 9 Dec | Set up; read data dictionary sections 6 to 8; sign off in `CONTRIBUTIONS.md` | — |
| 10–11 Dec | R1, `rule_brute_force`, on `m3/rules`: for each `login_success`, look back W seconds for at least N failures with the same username (case-insensitive) and IP. Skip events where `is_complete()` is False | `brute_force_then_success()` gives exactly one alert with all 6 event IDs; `failures_outside_window()` gives none |
| 11–12 Dec | R2, `rule_denied_then_login`: a firewall `denied` from the same IP comes **before** the success, within 600 s | `denied_then_login()` gives exactly one alert |
| 12 Dec | `run_rules`: severity table (section 8), the +20 bonus when R1 and R2 share a success, reason strings saying "indicator requiring analyst review" | Severity tests pass |
| 12 Dec, 22:00 | Pull request open (brief tests **3 and 4**) | Tests green |
| 15 Dec | Brief test 5: every alert's `matched_event_ids` all exist in the event list | Test passes |
| 16–20 Dec | `export.py`: alerts plus their supporting raw records to CSV. Decide and test the edge cases: an event exactly on the window boundary (in or out?), two successes after one brute force (one alert or two?) | Decisions written in the data dictionary, with tests |
| 21–24 Dec | Architecture document with a diagram (generator → loaders → SQLite → rules → alerts → CLI/dashboard; ground truth → evaluation). With Marwan, choose the final N and W from the sweep | `docs/architecture.md` |
| 25–28 Dec | Paper: detection logic, discussion, false positives (forgot password, NAT and shared IPs), limitations (success from a different IP, the evaluation built on our own generator) | Drafts in the repo |
| 29–30 Dec | Presentation slides (with Marwan); cross-explain rehearsal (explain Abdallah's loaders) | — |

**Viva questions to prepare:**
- Why a sliding window and not fixed time blocks? Give an attack that fixed blocks would miss.
- Why N=5 and W=5 minutes, and what did the sweep show?
- Why must the firewall denial come before the login in R2?
- Explain the severity formula on a real alert, out loud.
- Someone forgot their password 5 times. Does R1 fire? What did we decide, and why?
- Why do NAT and shared office IPs cause false positives in R2?

---

## Member 4: Marwan Rasim Ali

**Owns:** `evaluation.py` (scoring, latency, threshold sweep), `dashboard/app.py`.
**Paper:** experiments, results and figures.
**Related-work topic:** how detection systems are evaluated (precision, recall, test
sets), and SOC analyst workflow and dashboards.
**Data dictionary section:** 9.

| Dates | Task | Done when |
|---|---|---|
| 9 Dec | Accept the GitHub invite; set up; read data dictionary section 9; sign off | — |
| 10–12 Dec | `score()` on `m4/evaluation`: attack-level TP/FP/FN, then precision, recall and F1. Uses the `csv` module and a small hand-written `ground_truth.csv` in the test | 1 detected attack, 1 missed, 1 false-positive alert gives tp=1, fn=1, fp=1; two alerts on one attack count as 1 TP; no alerts does not divide by zero |
| 12 Dec, 22:00 | Pull request open | Tests green |
| 15 Dec | Dashboard skeleton: Streamlit reads the SQLite file only (never the log files, never ground truth) | `streamlit run logsight/dashboard/app.py` opens |
| 16–20 Dec | Dashboard: event volume over time, alert totals, severity breakdown, search and filters, click an alert to see its raw records (brief test 5), the quality summary, an export button (uses Abdullah's `export.py`). Every alert is labelled "indicator requiring analyst review". Then `measure_latency(sizes)` | Every brief dashboard requirement visible in screenshots |
| 21–23 Dec | `sweep`: N from 3 to 10 and W from 1 to 15 minutes, on **seeds 1 to 3 only**. Choose the thresholds with Abdullah, then freeze them | Sweep table in `docs/experiment_log.md` |
| 24 Dec | **One** run on the held-out seeds 101 to 103 with the frozen thresholds. Latency at 1k, 10k and 50k events, median of 5 runs, with your machine's spec | Final numbers in `docs/experiment_log.md` |
| 25–28 Dec | Paper: experiments, results, figures (precision and recall against N; latency against size) | Draft in the repo |
| 29–30 Dec | Slides (with Abdullah); check that every number in the paper matches the experiment log | — |

**Viva questions to prepare:**
- Why score per attack instead of per event?
- Why are the held-out seeds run only once? What would tuning on them do to our numbers?
- What is the difference between precision and recall, using one of our alerts as the example?
- What exactly does the latency number include, and on what machine was it measured?
- Why does the dashboard read only the database?
- Our generator was written by the same team that wrote the rules. Why is that a limitation?

---

## If someone falls behind

- Slipping by a day: say so in the evening update. Nothing else changes.
- Slipping by more than 2 days: Aly re-splits the remaining work at the next
  checkpoint. Nobody silently takes over another member's file, because then the
  owner can't defend it in the viva.
- If the full pipeline isn't working by 13 Dec, we submit what works and list the rest
  under "remaining tasks". The module email says partial progress is fine.
