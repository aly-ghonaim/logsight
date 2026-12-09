# LogSight (P5 Mini-SIEM): team plan to finish by 1 Jan 2027

## Context

Today is 8 Dec 2026. The deadline is 1 Jan 2027, 23:59 Cairo time (still "proposed"), so there are 24 days left. The presentation slot is on 2 or 9 Jan.
The team has 4 members, and each has Claude Pro, which includes Claude Code.
Estimated remaining work is about 130–150 person-hours, roughly 35–40 hours each.

**Done so far** (repo `github.com/aly-ghonaim/logsight`, private, commit `7685c36`):
- `docs/data_dictionary.md`: schema, source mappings, R1/R2, severity, ground-truth format.
- `logsight/generators/generate.py`: seeded generator writing `ssh_auth.log`, `firewall.csv`, `ground_truth.csv`, with 7 tests.
- `data/samples/`: tiny hand-written logs with deliberate bad lines.
- `logsight/config.py` (`LOGSIGHT_YEAR`), pinned `requirements.txt`, Python 3.12 venv.

**Goal:** four people, each driving their own Claude Code, build in parallel without integration breaking. Everyone must be able to defend their own code in the viva. The software, docs and paper should be submitted on **31 Dec**, a day early.

The plan works by fixing the interfaces on Day 0. After that, each member's work depends only on `schema.py` and their own fixtures, never on another member's unfinished code.

**New hard deadline (from the module email): progress submission, Mon 14 Dec 2026, 17:00 Egypt time.** The team leader (Aly) submits both items on Moodle:
1. **GitHub repository link** with all work so far. Decision: **make the repo public** so markers can open it.
2. **PDF progress report** covering the project, proposed solution, tools used, completed work and remaining tasks.

Only actual progress is required. Decision: aim for a **full CLI beta** (loaders + storage + both rules + CLI end to end) by 13 Dec, and report honestly whatever state it reaches.

---

## 0. Progress submission plan (9–14 Dec)

| Date | Who | What | Done when |
|---|---|---|---|
| **9 Dec** | Claude (Aly's session) | Day 0 items (section 1), push, **make the repo public** (`gh repo edit --visibility public --accept-visibility-change-consequences`) | Repo opens logged-out; `pytest` green |
| **9 Dec, evening** | Aly | Kickoff: invite the 3 members (need their GitHub usernames), everyone set up and on their task card | 4 clones, 4 green test runs |
| **10–12 Dec** | M2 | `ssh_loader`, `firewall_loader`, `storage` + quality summary; tests 1, 2, 6 | Sample files give 9 SSH events + 1 skipped; firewall issues for `not-a-time` and `dropped` |
| **10–12 Dec** | M3 | `rules.py` (R1, R2, severity, reasons) on fixtures; tests 3, 4 | Fixture brute force fires R1; near misses do not |
| **10–12 Dec** | M4 | `evaluation.score()` on a hand-made truth table + a CLI-printable summary | Test with known TP/FP/FN passes |
| **10–12 Dec** | Aly | `cli.py` wiring; reviews and merges PRs; collects evidence for the report | — |
| **12 Dec, 22:00** | All | All PRs merged into `main` | — |
| **13 Dec** | Aly + Claude | End-to-end run on `data/samples/` and seed 1; fix integration bugs; **tag `v0.1-progress`** | CLI prints quality summary + 1 R1 + 1 R2 alert on the samples |
| **13 Dec** | Claude drafts, team reviews | `docs/progress_report.md` → PDF, written from the **actual** repo state at the tag | Every claim matches a file, a test or a CLI output |
| **14 Dec, by 12:00** | Aly | Submit the PDF + repo link on Moodle (5 h buffer before 17:00) | Moodle shows submitted |

**Fallback:** if the CLI isn't end to end by the night of 13 Dec, don't push late code. Tag what works, and the report lists the rest under "remaining tasks". The email says partial progress is expected.

**Progress report outline** (about 4–6 pages; file name `LogSight_P5_Progress_Report.pdf`):
1. Project and problem: P5 Mini-SIEM; team, roles.
2. Proposed solution: architecture diagram (generator → loaders → common schema → SQLite → rules → alerts → CLI/dashboard; ground truth → evaluation), the two rules, severity, the safety constraints.
3. Tools used: Python 3.12, pandas, SQLite (stdlib), Streamlit (planned), pytest, Git/GitHub. Claude Code is declared as AI assistance, matching `docs/ai_use_log.md`.
4. Completed work: data dictionary, generator with ground truth, loaders, rules, CLI. Evidence: test count, sample CLI output, commit history per member.
5. Remaining tasks and timeline to 1 Jan: dashboard, evaluation runs, docs, paper.
6. Risks and how they are handled.

PDF conversion: pandoc if it's installed; otherwise export from Word or print from a browser. I'll check which is available when the report is written.

---

## 1. Day 0 (8–9 Dec): what I do after approval, then team kickoff

Done by me (Claude, in Aly's session), committed and pushed to `main`:

1. **`CLAUDE.md` at the repo root.** All four Claude Code sessions read it automatically, so all four behave the same way. It contains:
   - the viva rule (readable code, explain every function, no clever one-liners);
   - the safety rules (synthetic data only, RFC 5737 IPs, offline);
   - "the data dictionary is the source of truth";
   - tests first;
   - "update `docs/ai_use_log.md` in every PR";
   - "never edit another member's module without asking".
2. **`logsight/schema.py`, the shared contract**, with `EventAction` (Enum) and frozen dataclasses `Event`, `IngestIssue`, `Alert`, whose fields come exactly from the data dictionary. Member 1 owns this file.
3. **Stub modules** holding only the agreed function signatures and docstrings, each raising `NotImplementedError`, so every member starts from a defined contract:
   - `logsight/ingestion/ssh_loader.py`: `load_ssh(path) -> (list[Event], list[IngestIssue])`
   - `logsight/ingestion/firewall_loader.py`: `load_firewall(path) -> (list[Event], list[IngestIssue])`
   - `logsight/storage.py`: `save(db, events, issues)`, `load_events(db)`, `save_alerts(db, alerts)`, `load_alerts(db)`, `quality_summary(db) -> dict`
   - `logsight/rules.py`: `rule_brute_force(events, n=5, window_s=300)`, `rule_denied_then_login(events, d=1, window_s=600)`, `run_rules(events) -> list[Alert]` (applies the severity and the +20 bonus)
   - `logsight/export.py`: `export_alerts_csv(alerts, events, path)`
   - `logsight/evaluation.py`: `score(alerts, ground_truth_csv) -> dict`, `measure_latency(sizes)`, `sweep(n_values, w_values, seeds)`
   - `logsight/cli.py`: `python -m logsight.cli run --ssh F --firewall F --db F` prints the quality summary and alerts.
   - `logsight/dashboard/app.py`: Streamlit, reads the SQLite file only.
4. **`tests/fixtures.py`** with hand-built `Event` lists (a brute-force sequence, a near miss, denied-then-login), so the rules and evaluation can be tested before the loaders exist.
5. **`.gitattributes`** (`* text=auto eol=lf`) to stop Windows line-ending noise between members.
6. **`docs/PROJECT_PLAN.md`**: a copy of this plan for the team.

**Simplification from the original layout:** I'd use one `rules.py` with plain functions in place of `rules/base.py` plus a class hierarchy. Two rules don't need a base class, and it's one less thing to explain in a viva.

**Team kickoff (Aly, 1 hour, 9 Dec):**
- Invite the 3 members as collaborators. I need their GitHub usernames.
- Each member: clones the repo, creates the venv (`py -3.12 -m venv .venv`, `pip install -r requirements.txt`), runs `python -m pytest` (7 green), and opens Claude Code in the repo.
- Everyone reads `docs/data_dictionary.md` and signs off on it (commit their name in `CONTRIBUTIONS.md`).
- Each member sets `git config user.name` and `user.email` to their own GitHub identity.

---

## 2. Who owns what (balanced for the viva)

**Team:**
- M1 Aly Ghoneim (team lead)
- M2 Abdallah Elbadrawy
- M3 Abdullah Eissa
- M4 Marwan Rasim Ali

M2–M4 follow the order you listed them in. Swap them freely; nothing else in the plan changes.

**Student IDs** go in the PDF report only, **not** in the repo. The repo becomes public, so `CONTRIBUTIONS.md` uses names and GitHub usernames only.

| Member | Owns (code + tests) | Paper sections | Viva "home" topic |
|---|---|---|---|
| **1: Aly (lead)** | `schema.py`, generator, `cli.py`, integration, merges | Introduction, data/generator methodology, editing the whole paper | Schema design, ground truth, threat model |
| **2** | both loaders, `storage.py`, quality summary | Pipeline and normalisation methodology, reproducibility | Parsing, timestamps, validation, data-quality |
| **3** | `rules.py`, severity, reason strings, `export.py` | Detection logic, discussion and false positives | R1/R2 logic, windows, severity formula |
| **4** | `evaluation.py`, Streamlit dashboard | Experiments and results, figures | Metrics, held-out data, latency, UI |

**Related work, everyone:** each member finds and reads **3 peer-reviewed sources** on their topic (12 in total). Every source must be opened and read by a human. Claude may not supply references from memory.

## 3. Brief's six required tests: owner for each

| # | Test | Owner |
|---|---|---|
| 1 | Both loaders import correct record counts | M2 |
| 2 | Normalised events have consistent fields and UTC timestamps | M2 |
| 3 | Repeated failures then success trigger R1 | M3 |
| 4 | Unrelated events outside the window do not trigger | M3 |
| 5 | Every alert shows its supporting records | M3 (alert to events) + M4 (dashboard drill-down) |
| 6 | Missing fields or bad timestamps appear in the quality summary | M2 |

Extra: the evaluation scorer is tested on a hand-made truth table (M4). The CLI end-to-end run on `data/samples/` must produce exactly 1 R1 alert and 1 R2 alert (M1).

---

## 4. Timeline

| Dates | Milestone | M1 Aly | M2 | M3 | M4 |
|---|---|---|---|---|---|
| **9–14 Dec** | **Progress submission** (section 0) | Day 0, CLI, integration, report, submit | Loaders, storage, quality summary | R1, R2, severity, reasons | `score()` on fixtures |
| **15 Dec** | Read marker feedback | Adjust the plan from the feedback; start related work | `alert_events` link, test 5 | Test 5 (alert to records) | Dashboard skeleton on the beta DB |
| **16–20 Dec** | Feature-complete | Bug triage, coverage ≥80% | Edge cases (padded day, bad IPs) | `export.py`, threshold parameters | Dashboard: volume, totals, severity, search, drill-down, filters; latency harness |
| **20 Dec** | **Feature freeze** | | | | |
| **21–24 Dec** | Evaluation + docs | README clean-install test **on M3's machine** | User guide | Architecture doc (diagram) | Sweeps on seeds 1–3; then **one** held-out run on 101–103; latency 1k/10k/50k; experiment log |
| **25–28 Dec** | Paper draft + report | Intro, methodology, edit | Methodology (pipeline), reproducibility | Detection, discussion | Results, figures |
| **28 Dec** | **Code freeze** (bug fixes only, via PR) | | | | |
| **29–30 Dec** | Polish | Paper edit pass, check references, AI-use declaration | Engineering report sections | Slides | Slides; check figures match the experiment log |
| **31 Dec** | **Submit** (a day early) | Build the zip package, submit | Cross-explain rehearsal | Cross-explain rehearsal | Cross-explain rehearsal |
| **2 or 9 Jan** | Presentation + viva | | | | |

**Rule:** if a member slips more than 2 days, Aly re-splits that day's work at the next checkpoint. Nobody silently takes over someone else's module.

---

## 5. How each member uses Claude Pro (same process for all four)

Per task:
1. `git checkout -b m<N>/<task>`, for example `m2/ssh-loader`.
2. Start a **fresh** Claude Code session for each task to save usage. Paste the task card (section 6).
3. Ask Claude to write the **tests first**, run them, and see them fail. Then implement until they pass: `python -m pytest`.
4. Ask Claude: *"Explain every function in this file as if I'm in my viva. What breaks if I change X?"* Then write 3–5 lines **in your own words** in `docs/ai_use_log.md`.
5. Open a PR. Another member reviews it and must be able to explain it. That reviewer can ask their own Claude to review the diff too.
6. Aly merges.

**Saving Pro usage** (Pro limits reset over time windows):
- Use **Sonnet** for routine coding. Save **Opus** for design questions and reviews.
- Keep each session to one module. Don't ask Claude to "look at the whole repo".
- When a session gets long, start a new one with a one-paragraph summary of where you are.

**Optional skills for teammates** (Aly's own skills aren't on their machines): `npx skills add github/awesome-copilot@pytest-coverage -g -y`, and for M4, `npx skills add streamlit/agent-skills@developing-with-streamlit -g -y`.

## 6. Task cards (paste into Claude Code)

Each card goes into `docs/PROJECT_PLAN.md` in full. Each one is short and states:
- the files the member may touch;
- the contract (signatures from `schema.py` and the stubs);
- the tests it must pass (from section 3);
- the data dictionary sections that apply;
- "explain each function after writing it".

- **M2 SSH loader:** parse the syslog mapping (dictionary section 3A). Handle the space-padded day and invalid IPs (`ipaddress`). Unrecognised lines become an `IngestIssue` and no event (section 4). Fixture: `data/samples/ssh_sample.log`, which expects 9 events and 1 skipped line.
- **M2 firewall loader:** `csv` module. `dropped` and `not-a-time` produce issues (fixture `firewall_sample.csv`).
- **M2 storage:** stdlib `sqlite3`. Tables `events`, `ingest_issues`, `alerts`, `alert_events`. `quality_summary` returns counts per section 5.
- **M3 rules:** sliding window looking back from each `login_success`. Skip events missing required fields. Usernames are compared case-insensitively. Reason strings follow section 6. Severity follows the section 8 table.
- **M4 evaluation:** attack-level TP/FP/FN as in dictionary section 9. Sweep N 3–10 and W 1–15 min on seeds 1–3 only.
- **M4 dashboard:** reads SQLite only. The wording says "indicator requiring analyst review".

---

## 7. Deliverables checklist (mapped to marks)

- [ ] Working CLI and dashboard, clean install from the README (15)
- [ ] R1/R2 explainable, alert to original records (10)
- [ ] Six brief tests plus the evaluation, ≥80% coverage, false positives documented (8)
- [ ] README, user guide, architecture, engineering report, Git history per member (5)
- [ ] Each member demos their module and answers questions (7)
- [ ] Paper: question, related work (12 real sources), methodology, held-out results, limitations including the circular evaluation, AI-use declaration (25)
- [ ] Submission zip: code, samples, generator and seeds (not generated data), tests, docs, paper (PDF + source), slides, `CONTRIBUTIONS.md`

## 8. Risks

| Risk | Mitigation |
|---|---|
| Integration breaks late | Frozen `schema.py` + stubs on Day 0; CLI end to end by 15 Dec |
| Paper rushed | Related work starts 10 Dec; results come from the experiment log, not from memory |
| Tuning on the test set | Held-out seeds run **once**, on 21–24 Dec, after the thresholds are frozen |
| Invented references | Every source is opened and read by a human; DOIs checked |
| A member can't explain their code | Explanation in `ai_use_log.md` per PR; cross-explain rehearsal on 31 Dec |
| Pro usage runs out near the deadline | Most coding done by 20 Dec; Sonnet for routine work |
| Deadline or paper date differs | Aly confirms with the module team this week |

## 9. Verification

- Day 0: `python -m pytest` passes (generator tests; stubs untested). `python -c "import logsight.schema"` works.
- 15 Dec: `python -m logsight.cli run --ssh data/samples/ssh_sample.log --firewall data/samples/firewall_sample.csv --db out.db` prints 1 R1 alert (`deploy` from 192.0.2.45) and 1 R2 alert, and the quality summary shows the bad lines.
- 20 Dec: `python -m pytest --cov=logsight` reports ≥80%. `streamlit run logsight/dashboard/app.py` opens, and selecting an alert shows its raw records.
- 24 Dec: the held-out score is recorded in `docs/experiment_log.md`, with the seed, parameters and machine spec.
- 30 Dec: a fresh clone on a different member's machine, following only the README, reproduces the held-out numbers.


---

## Appendix: paste-ready task cards

Start a fresh Claude Code session in the repo, on your branch, and paste your card.

### M2: Abdallah Elbadrawy, branch `m2/loaders`
```
I'm Member 2 on LogSight. Read CLAUDE.md and docs/data_dictionary.md sections 2-5 first.
Task: implement logsight/ingestion/ssh_loader.py (load_ssh), logsight/ingestion/firewall_loader.py
(load_firewall) and logsight/storage.py (save, load_events, save_alerts, load_alerts, quality_summary).
Keep the stub signatures. Use only the standard library (re, csv, ipaddress, datetime, json, sqlite3).
Tests first, in tests/test_loaders.py and tests/test_storage.py, covering:
 - data/samples/ssh_sample.log -> 9 events + 1 IngestIssue ("unrecognised") for the
   "Connection closed" line; the bob line has an invalid IP (999.1.1.1) -> event + issue
 - data/samples/firewall_sample.csv -> issues for "not-a-time" and "dropped"
 - every event has an ISO 8601 UTC timestamp and the right event_id
 - quality_summary reports the bad lines
After each function, explain it to me as if I'm in my viva.
```

### M3: Abdullah Eissa, branch `m3/rules`
```
I'm Member 3 on LogSight. Read CLAUDE.md and docs/data_dictionary.md sections 6-8 first.
Task: implement logsight/rules.py (rule_brute_force, rule_denied_then_login, run_rules) and
logsight/export.py. Keep the stub signatures. Build only on tests/fixtures.py; don't wait for the loaders.
Tests first, in tests/test_rules.py:
 - brute_force_then_success() -> exactly one R1 alert, matched_event_ids = all 6 events
 - failures_outside_window() -> no R1 alert
 - denied_then_login() -> exactly one R2 alert
 - events where is_complete() is False are ignored
 - severity follows the section 8 table, including the +20 bonus when R1 and R2 share a success
 - reason strings say "indicator requiring analyst review"
Use plain for-loops (no pandas). Explain the threat model in the comments.
After each function, explain it to me as if I'm in my viva.
```

### M4: Marwan Rasim Ali, branch `m4/evaluation`
```
I'm Member 4 on LogSight. Read CLAUDE.md and docs/data_dictionary.md section 9 first.
Task: implement score() in logsight/evaluation.py (attack-level TP/FP/FN, precision, recall, F1).
Keep the stub signature. Tests first, in tests/test_evaluation.py, using a small hand-written
ground_truth.csv in tmp_path and hand-made Alert objects:
 - one detected attack, one missed attack, one false-positive alert -> tp=1, fn=1, fp=1
 - two alerts on the same attack count as one TP, not an FP
 - no alerts -> precision handled without dividing by zero (document the choice)
Use the csv module. After each function, explain it to me as if I'm in my viva.
Later (after 15 Dec): Streamlit dashboard in logsight/dashboard/app.py.
```

### M1: Aly Ghoneim, branch `m1/cli`
```
I'm Member 1 on LogSight. Read CLAUDE.md first.
Task: implement logsight/cli.py: `python -m logsight.cli run --ssh F --firewall F --db F`
loads both sources, saves to SQLite, runs run_rules, saves the alerts, and prints the
quality summary and then each alert with its reason and matched raw records.
Test: on data/samples/ it prints exactly 1 R1 alert (deploy from 192.0.2.45) and 1 R2 alert.
Use argparse. After each function, explain it to me as if I'm in my viva.
```
