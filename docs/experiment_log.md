# Experiment log

Owner: Member 4. Every number in the paper comes from this file.

**Status on 31 Dec 2026: runs 1-3 recorded below**, on `main` at commit `38b5473` (all PRs merged).
Run by Claude at Aly's request because the 24 Dec runs had not happened; Marwan to check and be able to explain them.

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

**Update 31 Dec:** this section was written before the hard cases (22 Dec): slow and distributed
brute force and two benign look-alikes. They are built to fool fixed thresholds, so the scores below are not perfect.

## Run 1: threshold sweep (seeds 1-3)

- Date: Thu 31 Dec 2026
- Commit: `38b5473`
- Command: `python -m logsight.evaluation sweep`
- Table:

| n | window_s | tp | fp | fn | precision | recall | f1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 3 | 60 | 140 | 150 | 40 | 0.483 | 0.778 | 0.596 |
| 3 | 120 | 140 | 150 | 40 | 0.483 | 0.778 | 0.596 |
| 3 | 180 | 145 | 150 | 35 | 0.492 | 0.806 | 0.611 |
| 3 | 240 | 169 | 150 | 11 | 0.530 | 0.939 | 0.677 |
| 3 | 300 | 170 | 151 | 10 | 0.530 | 0.944 | 0.679 |
| 3 | 360 | 170 | 151 | 10 | 0.530 | 0.944 | 0.679 |
| 3 | 420 | 170 | 153 | 10 | 0.526 | 0.944 | 0.676 |
| 3 | 480 | 170 | 161 | 10 | 0.514 | 0.944 | 0.665 |
| 3 | 540 | 170 | 167 | 10 | 0.504 | 0.944 | 0.658 |
| 3 | 600 | 170 | 175 | 10 | 0.493 | 0.944 | 0.648 |
| 3 | 660 | 170 | 182 | 10 | 0.483 | 0.944 | 0.639 |
| 3 | 720 | 170 | 189 | 10 | 0.474 | 0.944 | 0.631 |
| 3 | 780 | 170 | 193 | 10 | 0.468 | 0.944 | 0.626 |
| 3 | 840 | 170 | 202 | 10 | 0.457 | 0.944 | 0.616 |
| 3 | 900 | 170 | 209 | 10 | 0.449 | 0.944 | 0.608 |
| 4 | 60 | 130 | 55 | 50 | 0.703 | 0.722 | 0.712 |
| 4 | 120 | 130 | 60 | 50 | 0.684 | 0.722 | 0.703 |
| 4 | 180 | 130 | 60 | 50 | 0.684 | 0.722 | 0.703 |
| 4 | 240 | 134 | 60 | 46 | 0.691 | 0.744 | 0.717 |
| 4 | 300 | 156 | 60 | 24 | 0.722 | 0.867 | 0.788 |
| 4 | 360 | 160 | 60 | 20 | 0.727 | 0.889 | 0.800 |
| 4 | 420 | 160 | 62 | 20 | 0.721 | 0.889 | 0.796 |
| 4 | 480 | 160 | 69 | 20 | 0.699 | 0.889 | 0.782 |
| 4 | 540 | 160 | 75 | 20 | 0.681 | 0.889 | 0.771 |
| 4 | 600 | 160 | 83 | 20 | 0.658 | 0.889 | 0.757 |
| 4 | 660 | 160 | 90 | 20 | 0.640 | 0.889 | 0.744 |
| 4 | 720 | 160 | 98 | 20 | 0.620 | 0.889 | 0.731 |
| 4 | 780 | 160 | 100 | 20 | 0.615 | 0.889 | 0.727 |
| 4 | 840 | 160 | 109 | 20 | 0.595 | 0.889 | 0.713 |
| 4 | 900 | 160 | 118 | 20 | 0.576 | 0.889 | 0.699 |
| 5 | 60 | 120 | 40 | 60 | 0.750 | 0.667 | 0.706 |
| 5 | 120 | 120 | 60 | 60 | 0.667 | 0.667 | 0.667 |
| 5 | 180 | 120 | 60 | 60 | 0.667 | 0.667 | 0.667 |
| 5 | 240 | 120 | 60 | 60 | 0.667 | 0.667 | 0.667 |
| 5 | 300 | 124 | 60 | 56 | 0.674 | 0.689 | 0.681 |
| 5 | 360 | 146 | 60 | 34 | 0.709 | 0.811 | 0.756 |
| 5 | 420 | 150 | 61 | 30 | 0.711 | 0.833 | 0.767 |
| 5 | 480 | 150 | 68 | 30 | 0.688 | 0.833 | 0.754 |
| 5 | 540 | 150 | 75 | 30 | 0.667 | 0.833 | 0.741 |
| 5 | 600 | 150 | 83 | 30 | 0.644 | 0.833 | 0.726 |
| 5 | 660 | 150 | 89 | 30 | 0.628 | 0.833 | 0.716 |
| 5 | 720 | 150 | 97 | 30 | 0.607 | 0.833 | 0.703 |
| 5 | 780 | 150 | 100 | 30 | 0.600 | 0.833 | 0.698 |
| 5 | 840 | 150 | 108 | 30 | 0.581 | 0.833 | 0.685 |
| 5 | 900 | 150 | 118 | 30 | 0.560 | 0.833 | 0.670 |
| 6 | 60 | 120 | 31 | 60 | 0.795 | 0.667 | 0.725 |
| 6 | 120 | 120 | 47 | 60 | 0.719 | 0.667 | 0.692 |
| 6 | 180 | 120 | 47 | 60 | 0.719 | 0.667 | 0.692 |
| 6 | 240 | 120 | 47 | 60 | 0.719 | 0.667 | 0.692 |
| 6 | 300 | 120 | 47 | 60 | 0.719 | 0.667 | 0.692 |
| 6 | 360 | 125 | 47 | 55 | 0.727 | 0.694 | 0.710 |
| 6 | 420 | 141 | 47 | 39 | 0.750 | 0.783 | 0.766 |
| 6 | 480 | 150 | 54 | 30 | 0.735 | 0.833 | 0.781 |
| 6 | 540 | 150 | 58 | 30 | 0.721 | 0.833 | 0.773 |
| 6 | 600 | 150 | 61 | 30 | 0.711 | 0.833 | 0.767 |
| 6 | 660 | 150 | 66 | 30 | 0.694 | 0.833 | 0.758 |
| 6 | 720 | 150 | 74 | 30 | 0.670 | 0.833 | 0.743 |
| 6 | 780 | 150 | 76 | 30 | 0.664 | 0.833 | 0.739 |
| 6 | 840 | 150 | 80 | 30 | 0.652 | 0.833 | 0.732 |
| 6 | 900 | 150 | 85 | 30 | 0.638 | 0.833 | 0.723 |
| 7 | 60 | 98 | 30 | 82 | 0.766 | 0.544 | 0.636 |
| 7 | 120 | 98 | 30 | 82 | 0.766 | 0.544 | 0.636 |
| 7 | 180 | 98 | 30 | 82 | 0.766 | 0.544 | 0.636 |
| 7 | 240 | 98 | 30 | 82 | 0.766 | 0.544 | 0.636 |
| 7 | 300 | 98 | 30 | 82 | 0.766 | 0.544 | 0.636 |
| 7 | 360 | 98 | 30 | 82 | 0.766 | 0.544 | 0.636 |
| 7 | 420 | 100 | 30 | 80 | 0.769 | 0.556 | 0.645 |
| 7 | 480 | 108 | 33 | 72 | 0.766 | 0.600 | 0.673 |
| 7 | 540 | 116 | 34 | 64 | 0.773 | 0.644 | 0.703 |
| 7 | 600 | 116 | 35 | 64 | 0.768 | 0.644 | 0.701 |
| 7 | 660 | 116 | 37 | 64 | 0.758 | 0.644 | 0.697 |
| 7 | 720 | 116 | 40 | 64 | 0.744 | 0.644 | 0.690 |
| 7 | 780 | 116 | 43 | 64 | 0.730 | 0.644 | 0.684 |
| 7 | 840 | 116 | 44 | 64 | 0.725 | 0.644 | 0.682 |
| 7 | 900 | 116 | 46 | 64 | 0.716 | 0.644 | 0.678 |
| 8 | 60 | 86 | 30 | 94 | 0.741 | 0.478 | 0.581 |
| 8 | 120 | 86 | 30 | 94 | 0.741 | 0.478 | 0.581 |
| 8 | 180 | 86 | 30 | 94 | 0.741 | 0.478 | 0.581 |
| 8 | 240 | 86 | 30 | 94 | 0.741 | 0.478 | 0.581 |
| 8 | 300 | 86 | 30 | 94 | 0.741 | 0.478 | 0.581 |
| 8 | 360 | 86 | 30 | 94 | 0.741 | 0.478 | 0.581 |
| 8 | 420 | 86 | 30 | 94 | 0.741 | 0.478 | 0.581 |
| 8 | 480 | 87 | 30 | 93 | 0.744 | 0.483 | 0.586 |
| 8 | 540 | 92 | 30 | 88 | 0.754 | 0.511 | 0.609 |
| 8 | 600 | 95 | 30 | 85 | 0.760 | 0.528 | 0.623 |
| 8 | 660 | 95 | 30 | 85 | 0.760 | 0.528 | 0.623 |
| 8 | 720 | 95 | 30 | 85 | 0.760 | 0.528 | 0.623 |
| 8 | 780 | 95 | 30 | 85 | 0.760 | 0.528 | 0.623 |
| 8 | 840 | 95 | 30 | 85 | 0.760 | 0.528 | 0.623 |
| 8 | 900 | 95 | 30 | 85 | 0.760 | 0.528 | 0.623 |
| 9 | 60 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 120 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 180 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 240 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 300 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 360 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 420 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 480 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 540 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 600 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 660 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 720 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 780 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 840 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 9 | 900 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 60 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 120 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 180 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 240 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 300 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 360 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 420 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 480 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 540 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 600 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 660 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 720 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 780 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 840 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |
| 10 | 900 | 60 | 30 | 120 | 0.667 | 0.333 | 0.444 |

- Frozen values and reason: **N = 5, W = 300 s** (the defaults). Decided by Aly on 31 Dec: the code freeze has passed, and changing `rules.py` and the data dictionary one day before submission was too risky. Best on tuning was N = 4, W = 360 s (F1 0.800 against 0.681 for the defaults). The paper should say so and name it as future work.

## Run 2: held-out result (seeds 101-103)

- Date: Thu 31 Dec 2026
- Commit: `38b5473`
- Command: `python -m logsight.evaluation final --n 5 --window 300`
- Table:

| n | window_s | tp | fp | fn | precision | recall | f1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 5 | 300 | 122 | 63 | 58 | 0.659 | 0.678 | 0.668 |

- Errors by scenario: {'missed: attack_slow_brute_force': 28, 'missed: attack_distributed_brute_force': 30, 'false alert: benign_many_typos': 30, 'false alert: benign_shared_ip': 30, 'false alert: benign_normal+benign_shared_ip': 3}
- Reading: every miss is a slow or distributed brute force, and every false alert is a typo-prone user or a shared IP: exactly the four hard cases. The decision tree on the same seeds: precision 0.89, recall 0.83, F1 0.86 (`python -m logsight.tree_detector`).

## Run 3: latency

- Date: Thu 31 Dec 2026
- Commit: `38b5473`
- Command: `python -m logsight.evaluation latency`
- Machine: LENOVO 83DV, 13th Gen Intel(R) Core(TM) i7-13650HX, 16 GB RAM; Windows 11, AMD64, 20 CPUs, Python 3.12.10
- Table (seconds, median of 5 runs, reading the files to alerts saved in SQLite):

| size | events | median_s | min_s | max_s |
| --- | --- | --- | --- | --- |
| 2000 | 1970 | 0.137 | 0.116 | 0.228 |
| 10000 | 9971 | 0.540 | 0.450 | 1.589 |
| 50000 | 49986 | 5.466 | 4.764 | 6.955 |

- Smallest size is 2,000 records, not 1,000: the hard cases add 1,135 fixed records.

## Run 4: real FortiGate lab (31 Dec 2026)

- Date: Thu 31 Dec 2026
- Setup, logs and answer key: `data/lab/README.md` (FortiGate-VM 7.4.14, Kali SSH server, Windows attacker, RFC 5737 addresses, no internet)
- Command: `python -m logsight.cli run --ssh data/lab/ssh_lab.log --firewall data/lab/fortigate_lab.log --db lab.db`
- Result: R1 at 15:16:01Z (score 45) and R2 at 15:28:49Z (score 45), both matching the answer key; no alert on the clean login at 15:12:07Z. 2 of 2 attacks found, 0 false alerts.
- Limits: one hand-made capture with two attacks. It shows the loaders and rules work on real FortiGate and OpenSSH logs; it is not a benchmark.

