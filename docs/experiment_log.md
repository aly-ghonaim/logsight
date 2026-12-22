# Experiment log

Owner: Member 4. Every number in the paper comes from this file.

**Status on 14 Dec 2026: nothing has been measured yet.** The loaders, storage
and rules are not merged, so there are no results to record.

## Protocol (fixed before any result)

1. **Scoring** is per attack (data dictionary section 9).
   - Precision = detected attacks / (detected attacks + false alerts).
   - Recall = detected attacks / all attacks.
   - A second alert on the same attack counts neither way.
   - With no alerts, precision is recorded as 0.
2. **Tune** on seeds 1-3 only: `python -m logsight.evaluation sweep`
   (N = 3 to 10 failures, W = 1 to 15 minutes; R2 stays at D=1, 600 s).
3. **Freeze** N and W with Member 3 and write them below with the reason, before
   step 4. If they differ from 5 and 300 s, Member 3 changes the defaults in
   `rules.py` and the data dictionary.
4. **Test once** on held-out seeds 101-103:
   `python -m logsight.evaluation final --n 5 --window 300` (use the frozen values).
   If detection code changes after this run, say so here and report both runs.
5. **Latency:** `python -m logsight.evaluation latency`. Median of 5 runs at about
   1k, 10k and 50k events, timed from reading the log files to alerts saved in
   SQLite. Record the laptop model and RAM.

## What to expect from the sweep

This follows from the generator's code. It is not a measurement.

| Scenario | What the generator writes |
|---|---|
| Brute-force attack | 6-8 failures, then success, all within about a minute |
| Forgetful user | 1-3 failures, then success |
| Near miss, outside window | 5-7 failures, success 400-900 s later |

So every N from 4 to 6 with W from 1 to 6 minutes should score the same. The
sweep cannot choose between them: state a reason for the chosen values (margin
on both sides), not "best score". R2's attack and near-miss timings also sit
clearly on either side of 600 s.

A perfect held-out score would therefore show that the code matches the design,
not that it would work on real logs.

## Run 1: threshold sweep (seeds 1-3)

- Date:
- Commit:
- Table:
- Frozen values and reason:

## Run 2: held-out result (seeds 101-103)

- Date:
- Commit:
- Table:
- Errors by scenario:

## Run 3: latency

- Date:
- Commit:
- Machine:
- Table:
