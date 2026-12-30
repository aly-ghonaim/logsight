# Paper section: Experiments (draft, Member 4)

Draft written with Claude on 14 Dec 2026, before any measurement. Rewrite it in
your own words. Fill Results only from `docs/experiment_log.md`.

## Data

All experiments use synthetic SSH and firewall logs from a seeded generator, so
a given seed always produces the same files. One dataset holds about 3,000
records and 40 injected attacks: 20 brute-force sequences and 20
denied-then-login sequences. It also holds 60 near misses built to look
suspicious without meeting a rule, 100 users who mistype a password, and
ordinary traffic. Labels are written to a separate file that only the evaluation
code reads.

## Metrics

We score per attack, because an analyst needs to know whether each intrusion was
noticed, not how many of its log lines matched. An attack is detected if any
alert's evidence includes one of its events. An alert that touches no attack is
a false positive. We report precision, recall and F1.

## Tuning and held-out testing

The R1 thresholds (failure count N and window W) are swept on seeds 1-3 and then
frozen. Final results come from a single run on seeds 101-103. Choosing
thresholds on test data is a known source of inflated results (Arp et al., 2022).

## Latency

We time the pipeline from reading the two log files to saving alerts in SQLite,
at about 1,000, 10,000 and 50,000 records, and report the median of five runs on
one named machine. Data generation and interpreter start-up are excluded.

## Results

*Pending: threshold sweep table, held-out precision, recall and F1, errors by
scenario, latency table. Planned figures: precision and recall against N, and
latency against dataset size.*

## Threats to validity

- **Circular evaluation.** The same team wrote the generator and the rules, and
  the scenarios were designed around the rule thresholds. High scores show that
  the implementation matches its specification.
- **No hard cases.** The data has no slow password guessing, no success from a
  second IP address, no shared (NAT) addresses with mixed users, and no forgetful
  user who fails five or more times.
- **Base rate.** Attacks are far more common in this data than in real logs. At
  a realistic base rate the same false alarm rate would give much lower precision
  (Axelsson, 2000).
- **Lab only.** Nothing was tested on real infrastructure (Arp et al., 2022).
