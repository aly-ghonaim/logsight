# LogSight: an explainable mini-SIEM for SSH and firewall logs

Aly Ghoneim, Abdallah Elbadrawy, Abdullah Eissa, Marwan Rasim Ali (CN5010, P5)

> **Draft status (31 Dec 2026). Delete this box before submission.**
> Merged by Claude at Aly's request from the section files in `docs/`. Each section names its
> source file and owner. The wording is the owners' own (or their Claude drafts). Changes made
> during the merge:
> - Headings renumbered; the "Owner" and "DRAFT" lines at the top of each file moved into the
>   section notes below.
> - The threat score appeared in both `report_detection.md` and `report_metrics_and_scoring.md`.
>   It appears once here (section 6.2), taken from the metrics file because that one also has the tree
>   score and the band equation.
> - The results tables in `report_detection.md` section 3 moved to Results (section 8), and the discussion stayed in
>   section 9.
> - Out-of-date statements corrected from `docs/experiment_log.md` and `data/lab/README.md`, each
>   marked **[updated in merge]**. Examples: "no hard cases", "40 attacks", "1,000 records", "not tested
>   on a real FortiGate", "results pending", and "N needs a decision".
> - `TODO (owner)` marks a part that does not exist yet.
>
> No result in this file is new. Every number comes from `docs/experiment_log.md` or the section
> files. **No paper in the related work has been read yet:** every citation below is a placeholder
> until its owner reads the paper and ticks it in `docs/related_work.md`.

## Abstract

> *Claude draft (31 Dec), for Aly to rewrite in his own words.*

LogSight is a small, offline security information and event management (SIEM) tool. It reads SSH
authentication logs and firewall logs, maps them to one event format, and raises alerts that an
analyst can check against the original log lines. Two correlation rules look back from every
successful login: R1 flags at least five failed passwords for the same user and address within
five minutes, and R2 flags a login from an address the firewall denied in the ten minutes before.
Each alert carries a reason and a threat score from 0 to 100. We tested the rules on synthetic,
seeded datasets with a separate answer key. The data includes four hard cases that fixed
thresholds are not designed to handle. On held-out data the rules reached precision 0.66,
recall 0.68 and F1 0.67, and every error was one of the hard cases. A decision tree trained on
behaviour features reached F1 0.86. However, its recall fell to 0.57-0.68 on attack types left out
of training. The pipeline processed 50,000 records in 5.5 s. On a real FortiGate-VM lab capture,
both attacks were found with no false alert.

## 1. Introduction

> *Claude draft (31 Dec), for Aly to rewrite in his own words. The research question is a proposal:
> Aly to confirm it matches the brief.*

A password-guessing attack on SSH leaves a trail of failed logins, and a blocked connection leaves
a denial in the firewall log. Each record looks harmless on its own. They matter when they are
followed by a successful login, because that is the moment an attempt may have become an
intrusion. A SIEM collects such records from several sources and correlates them, so an analyst
sees one alert instead of hundreds of separate lines. `[cite: SIEM paper, Aly]`

Many detectors work as black boxes, and an analyst who cannot see why an alert fired has to
trust it or ignore it. We therefore built LogSight around explainable rules. Every alert states
its reason in plain words and links to the exact log lines behind it.

**Research question.** How well can two explainable correlation rules over SSH and firewall logs
find brute-force and firewall-bypass logins, which realistic situations defeat them, and how do
they compare with a decision tree trained on the same behaviour?

**Scope and safety.** LogSight only reads files. It never blocks, scans or contacts anything. All
evaluation data is synthetic and uses only RFC 5737 documentation addresses. The one real capture
comes from an isolated lab with no internet. An alert is an indicator that needs an analyst's
review, never proof of compromise.

**Contributions.**

1. A pipeline that maps SSH syslog, firewall CSV and FortiGate traffic logs to one event schema
   with a data-quality summary (section 5).
2. Two explainable correlation rules with a threat score, and alerts that link back to the original
   log lines (section 6).
3. A seeded generator with a separate answer key and four hard cases built to defeat fixed
   thresholds (section 4).
4. A held-out evaluation of the rules against a decision-tree benchmark with SHAP explanations,
   plus a small real-firewall lab check (section 8).

## 2. Related work

Source: `docs/related_work.md` (each member's three papers). **None of these papers has been read
yet.** Each owner opens and reads his papers, ticks them, and replaces the note with two sentences
in his own words. Only papers that have been read may stay in the final paper.

> **TODO (Aly):** 3 papers on SIEM design and synthetic security datasets, plus sources on decision
> trees for intrusion detection and on SHAP / explainable AI. None are listed yet.

### 2.1 Log parsing and normalisation (Badrawy)

- **He et al. (2017), Drain.** Drain reads log lines as they arrive and groups similar ones, using
  a tree with a fixed depth. It had the best accuracy on four of its five datasets. We only read
  formats that we already know, so we use fixed rules for each one, but our loader cannot learn a
  new format.
- **Zhu et al. (2019).** The paper compares 13 parsers on 16 datasets. Drain has the best average,
  but no parser is good on all of them. It also says hand-written patterns are hard to maintain
  when log formats change, and our SSH loader has this problem.
- **He et al. (2021).** The survey splits log analysis into logging, compression, parsing and
  mining. Our loaders do the parsing and our rules do the mining. It does not cover security logs,
  so we only use it for the order of the steps.

### 2.2 Brute-force detection, event correlation and alert fatigue (Eissa)

> **TODO (Eissa):** read and write notes for Javed and Paxson (2013), Kotenko, Gaifulina and
> Zelichenok (2022), and Tariq et al. (2025).

### 2.3 Evaluating detection systems and SOC workflow (Marwan)

- **Axelsson (2000).** Real intrusions are rare, so even a small false alarm rate means most alarms
  are false. That is why LogSight reports precision as well as recall, and why a score on data full
  of attacks flatters a detector.
- **Arp et al. (2022).** The authors describe ten pitfalls, including choosing thresholds on the
  test set and evaluating only in a lab. The first is why we tune on seeds 1-3 and test once on
  101-103. The second is a limitation we have to state.
- **Alahmadi, Axon and Martinovic (2022).** SOC practitioners reported that many "false positives"
  are real triggers with a legitimate explanation, and that good alarms must be explainable and
  carry context. Our dashboard shows each alert's reason and original records to support that check.

## 3. System architecture

Source: `docs/architecture.md`. Owner: Eissa. It is a Claude draft from 30 Dec that Eissa still has to check against the code.

### 3.1 The whole system

```mermaid
flowchart LR
    GEN["generators/generate.py<br/>(seeded, synthetic)"] --> SSH["ssh_auth.log"]
    GEN --> FW["firewall.csv"]
    GEN --> GT["ground_truth.csv<br/>(answer key)"]

    SSH --> L1["ingestion/ssh_loader.py"]
    FW --> L2["ingestion/firewall_loader.py"]
    FG["FortiGate traffic log<br/>(optional, instead of the CSV)"] --> L2
    L2 -. "FortiGate lines" .-> L3["ingestion/fortigate_loader.py"]
    L3 --> EV
    L1 --> EV["Events and ingest issues<br/>(schema.py)"]
    L2 --> EV

    EV --> DB[("SQLite<br/>storage.py")]
    EV --> R["rules.py<br/>R1, R2, severity"]
    R --> AL["Alerts"]
    AL --> DB
    AL --> CLI["cli.py report"]
    DB --> CLI
    DB --> DASH["dashboard/app.py"]
    DASH --> EXP["export.py<br/>CSV"]

    EV --> T["tree_detector.py<br/>(benchmark only)"]
    AL --> E["evaluation.py"]
    T --> E
    GT --> E
    E -. "training labels, seeds 1-3 only" .-> T
```

*Figure: LogSight components. For the PDF, take a screenshot of the diagram as GitHub draws it.*

### 3.2 What happens in one run

1. `cli.py` checks that both log files exist.
2. Each loader turns its file into `Event` objects, plus an `IngestIssue` for every problem. The
   firewall loader also recognises a FortiGate traffic log and passes it to `fortigate_loader.py`.
   **[updated in merge]** It was tested on a real FortiGate-VM 7.4.14 log in our lab (section 8.5).
3. `storage.py` saves the events and issues in SQLite.
4. `rules.py` gets the events and returns alerts. Each alert lists the IDs of its evidence.
5. `storage.py` saves the alerts and their evidence IDs (`alert_events` table).
6. `cli.py` prints the data-quality summary, then each alert with its original log lines.
7. The dashboard later reads the same SQLite file. Its export button calls `export.py`.

### 3.3 The parts

| Part | Input | Output | Owner |
|---|---|---|---|
| `schema.py` | - | `Event`, `IngestIssue`, `Alert` | Aly |
| `generators/generate.py` | a seed | two logs and the answer key | Aly |
| `ingestion/` | one log file | events and issues | Badrawy |
| `storage.py` | events, issues, alerts | SQLite file, quality summary | Badrawy |
| `rules.py` | events | alerts with a score and a reason | Eissa |
| `export.py` | alerts and events | CSV file | Eissa |
| `evaluation.py` | alerts and the answer key | precision, recall, F1, latency | Marwan |
| `dashboard/app.py` | SQLite file | web page on this computer | Marwan |
| `tree_detector.py` | events, training labels | benchmark alerts (`DT`) | Aly |
| `cli.py` | two log files | printed report | Aly |

### 3.4 Design decisions

| Decision | Reason | Cost |
|---|---|---|
| One common `Event` format | The rules can compare SSH and firewall records without knowing either file format. | Fields only one source has are empty for the other. |
| Rules take a list of events, not a database | They can be tested with a few hand-made events. | All events must fit in memory. |
| Alerts store event IDs, not copies of log lines | The original record exists once, so the evidence cannot differ from the log. | Showing an alert needs a lookup by ID. |
| The answer key is a separate file | The rules cannot see the labels, so the scores are honest. Only `evaluation.py` opens it. | - |
| Event and alert IDs are built from the source and line number | The same input always gives the same IDs. | Editing a log file changes them. |
| SQLite in one file | It needs no server and works offline. | Not meant for many users at once. |

### 3.5 Safety limits

- Synthetic data and RFC 5737 addresses only.
- LogSight reads files. It never blocks, scans or contacts anything.
- Text from a log is not trusted, because an attacker chooses the username. SQL uses `?`
  placeholders, the dashboard shows log text as plain text, and the CSV export disarms cells that
  a spreadsheet would run as a formula.
- An alert is an indicator requiring analyst review, never proof of compromise.

## 4. Synthetic data and ground truth

> *Claude draft (31 Dec), for Aly to rewrite in his own words. Facts from
> `logsight/generators/generate.py` and data dictionary section 9.*

We could not use real logs. Real logs hold personal data and real addresses, and nobody can say
for certain which of their logins were attacks. We therefore wrote a generator. From one seed it
writes an SSH log, a firewall log and a separate answer key, `ground_truth.csv`, which labels every
record with its scenario and, for attacks, an attack ID. The same seed always gives the same three
files, so anyone can rebuild our datasets. The detector never reads the answer key; only
`evaluation.py` opens it.

All addresses come from the RFC 5737 documentation ranges, so no real host can appear. Attacks
come from 192.0.2.0/24 and ordinary users from 198.51.100.0/24. Because the generator gives the
answer away through addresses, user names and ports, the decision tree is not allowed to see them
(section 6.3). We tune on seeds 1-3, which also train the tree, and report final results only on
the held-out seeds 101-103.

**Table: scenarios in one dataset.**

| Scenario | Label | Per dataset |
|---|---|---|
| `benign_normal` | benign | 720 |
| `benign_forgot_password` (1-3 failures, then success) | benign | 100 |
| `near_miss_no_success`, `near_miss_outside_window`, `near_miss_denied_outside_window` | benign | 20 each |
| `attack_brute_force` | attack | 20 |
| `attack_denied_then_login` | attack | 20 |
| `benign_many_typos` (hard case) | benign | 10 |
| `benign_shared_ip` (hard case) | benign | 10 |
| `attack_slow_brute_force` (hard case) | attack | 10 |
| `attack_distributed_brute_force` (hard case) | attack | 10 |

That is 60 attacks per dataset and 180 on the three held-out seeds.

**Hard cases** (data dictionary section 9). Without them, every attack is obvious and every benign
case is clearly benign, so any correct implementation scores 100% by construction. They are
realistic situations the two rules were not designed to handle:

| Scenario | What happens | Expected effect |
|---|---|---|
| `benign_many_typos` | A real user fails 5-6 times in quick succession, then logs in | R1 fires: false positive |
| `benign_shared_ip` | Office behind one NAT address: one machine is denied on port 23/445/3389, a colleague logs in from the same address 1-8 minutes later | R2 fires: false positive |
| `attack_slow_brute_force` | 6-8 failures 45-90 s apart, then success | Fewer than 5 failures fall inside 300 s: R1 usually misses |
| `attack_distributed_brute_force` | 3-4 addresses each guess 2-4 times at one account; the last one gets in | No (user, IP) pair reaches 5: R1 misses |

The mix of hard cases is our choice, so the headline precision and recall depend on it.

## 5. Ingestion, normalisation and storage

Source: `docs/report_pipeline_normalisation.md`. Owner: Badrawy. His limitations are in section 10.

### 5.1 Overview

LogSight reads an SSH log, which is free text, and a firewall log, which is our own CSV file or a
FortiGate traffic log. The rules need to compare the two, so we first turn every line into the same
kind of record, called an `Event`.

1. `load_ssh` and `load_firewall` read the files. Each returns a list of events and a list of
   issues.
2. `storage.save` writes both lists to a SQLite file.
3. `storage.quality_summary` counts what was read, what was stored and what was skipped.

This part only uses the Python standard library and works offline.

### 5.2 The event format

Both sources use the same fields: an ID, the source file and line number, the original line, the
time, the action, and the user, IP addresses and ports if the log has them. Fields that no rule
needs, such as the SSH process ID, are kept together in one JSON field called `extra`.

The action can only be `login_failed`, `login_success`, `allowed` or `denied`. It is an `Enum`,
so a typing mistake in the code gives an error.

### 5.3 SSH log

We use one regular expression that matches failed and accepted logins, by password or by public
key. It gives us the user name, IP address, port, login method and process ID. The time and host
name come from the start of the line.

- Syslog does not write the year, so we take it from a constant, `LOGSIGHT_YEAR`.
- A one-digit day has an extra space (`Nov  4`), and the loader accepts that.
- Month names come from a small table in the code. Python's `%b` depends on the language of the
  computer, so it could fail on a laptop that is not set to English.
- OpenSSH 9.8 and later write `sshd-session` as the process name, not `sshd`. Our pattern only
  accepted `sshd`, so it found no logins at all in the log from our FortiGate lab (section 8.5). It
  now accepts both names, and a test checks this.

### 5.4 Firewall log

We read the CSV line by line so we can keep each original line. The header is line 1, so the data
starts at line 2. Excel can add a hidden byte-order mark at the start of a file, and the loader
removes it. If it stayed, the `timestamp` column would not be found.

The same loader also reads FortiGate traffic logs. Each line is a list of `key=value` pairs, and the
loader knows which format it has from the first line, so the command does not change. The time comes
from `eventtime`, which is already in UTC. If it is missing, we need `date`, `time` and `tz`
together, because `date` and `time` alone are the firewall's local time. The action `deny` becomes
`denied`. Actions such as `accept`, `close` and `timeout` become `allowed`, because the policy let
the session through. A value in quotes is read as one piece, so text inside it cannot look like
another field. The rules did not need any change. In the lab, the loader read all 22 firewall lines
of a real FortiGate-VM 7.4.14 log.

### 5.5 Time

All times are stored in UTC, for example `2026-11-24T14:22:01Z`. Rule R2 compares firewall times
with SSH times, so both have to be on the same clock. We only accept one exact format per source.
If a program guessed the format and got it wrong, the event would move in time and the rules could
miss it.

### 5.6 Bad lines

| Case | Example | Result |
|---|---|---|
| We cannot tell what happened | `Connection closed by ...`, or firewall action `dropped` | No event, one issue. The line counts as skipped. |
| We know what happened, but a field is wrong or missing | IP `999.1.1.1`, or time `not-a-time` | The event is stored with that field empty, plus one issue. |

If the empty field is one the rules need, they skip the event. The original line is always kept
with the event, so the wrong value can still be checked. User names are stored exactly as they
appear in the log, and the rules ignore capital letters when they compare them.

### 5.7 Storage

- **SQL placeholders.** Every value goes into SQL through a `?`. An attacker can choose the user
  name that appears in the log, so it could contain SQL. We tested this with the user name
  `x');DROP/**/TABLE/**/events;--` and it was stored as normal text.
- **Event IDs.** The ID is the source and the line number, for example `ssh_auth:8`. Loading the
  same file again replaces the rows and does not add copies.
- **Transactions.** If saving events fails halfway, nothing from that save is kept.
- **Alerts.** Each alert is saved with the IDs of its events, so we can always show the log lines
  behind it.

### 5.8 Ingestion results

**Table: lines read and stored.** The seeds are datasets made by our generator.

| Input | SSH lines | Firewall rows | Events | Skipped | Issues |
|---|---|---|---|---|---|
| Sample files | 10 | 5 | 13 | 2 | 4 |
| Seed 1 | 1,766 | 1,521 | 3,287 | 0 | 0 |
| Seed 2 | 1,737 | 1,521 | 3,258 | 0 | 0 |
| Seed 3 | 1,735 | 1,519 | 3,254 | 0 | 0 |
| FortiGate lab | 22 | 22 | 31 | 13 | 13 |

The four issues in the sample files are an unknown SSH message, an unknown firewall action, an
invalid IP and an invalid time. The 13 skipped lines in the lab log are messages that we do not use,
for example when the SSH service starts or PAM opens a session. The generator only makes clean
lines, so it does not test bad lines.

**Table: storage speed.** Median of 5 runs on a cloud machine (Intel Xeon 2.30 GHz, 2 cores,
Python 3.13).

| Step | 1,000 | 10,000 | 50,000 |
|---|---|---|---|
| Save events | 0.007 s | 0.032 s | 0.169 s |
| Read SSH lines | not measured | not measured | 0.62 s |

We measured this table on a cloud machine and the latency in section 8.4 on a laptop, so the times in
the two tables cannot be compared.

### 5.9 Reproducibility

- The same file gives the same event IDs and times. We loaded seeds 1, 2 and 3 twice to check.
- The year is fixed in the code, so the result does not depend on today's date.
- The time of an alert comes from the log.
- The generator uses seeds, so anyone can make the same datasets again.
- Library versions are fixed in `requirements.txt`.
- The tests check the expected counts for the sample files.

## 6. Detection logic and threat score

Sources: `docs/report_detection.md` sections 1-2 (owner: Eissa, a Claude draft he still has to
rewrite) and `docs/report_metrics_and_scoring.md` section 3 (Claude draft from 23 Dec, for Eissa to
adopt). `[cite]` marks a place for a paper from `docs/related_work.md`, only after reading it.

### 6.1 Rules R1 and R2

LogSight uses two correlation rules. Each looks backwards in time from a successful SSH login,
because a login is the moment an attempt may have become an intrusion.

**R1, brute force then success.** R1 fires when a successful login follows at least N = 5 failed
password logins for the same user and the same IP address within W = 300 seconds. Usernames are
compared without upper and lower case. Rejected SSH keys do not count, because they are not
password guesses. `[cite]`

**R2, denied then login.** R2 fires when the firewall denied an IP address and the same address
logged in over SSH within the next 600 seconds. The denial must come first: a denial after the
login does not show that a block was bypassed. R2 needs both logs, so neither log could show this
pattern alone. `[cite]`

**Sliding window.** The window ends at each login. With fixed five-minute blocks, an attack with
three failures at 14:04 and two failures and the login at 14:06 would be split between two blocks,
and neither block would hold five failures. The sliding window keeps them together.

**Edge cases.** We decided both and test them:

- An event exactly on the window edge counts. One second later does not.
- Two logins after one brute force give two alerts, one per login, if both are inside the window.
  An analyst has to check each session.

Events with a missing required field are skipped, and the data-quality summary reports them.

### 6.2 Threat-score equation

Each alert gets a score from 0 to 100 that ranks it for analyst review. It is not a probability
that the account was compromised.

**R1, brute force then success** (f = failed password logins for the same user and IP in the
W = 300 s before the success; R1 fires when f >= N = 5):

$$S_{R1} = 40 + \min\big(5\,(f - N),\ 20\big)$$

**R2, denied then login** (d = firewall denials of the source IP in the 600 s before the success;
R2 fires when d >= D = 1):

$$S_{R2} = 30 + \min\big(5\,(d - D),\ 15\big)$$

**Both rules on the same login:** each of the two alerts gets +20, because two independent logs
agree.

$$S = S_{\text{rule}} + 20 \quad \text{if R1 and R2 fire on the same successful login}$$

**Decision tree:** p is the share of attack logins among the training logins that reached the
same leaf. The tree alerts only when p >= 0.5.

$$S_{DT} = \text{round}(100 \cdot p)$$

**Severity band:**

$$\text{band}(S) = \begin{cases} \text{low} & S < 40 \\ \text{medium} & 40 \le S < 60 \\ \text{high} & 60 \le S < 80 \\ \text{critical} & S \ge 80 \end{cases}$$

**Worked example:** 7 failed logins and 1 firewall denial before the same success.
S_R1 = 40 + min(5 x 2, 20) = 50, plus 20 = **70, high**. S_R2 = 30 + min(0, 15) = 30, plus 20 =
**50, medium**. The highest score the rules can reach is 40 + 20 + 20 = 80, so "critical" needs R1
at full strength (9 or more failures) together with R2.

The caps stop one noisy source from pushing everything else down the list. The point values are our
own design choice. We did not derive them from data.

*Figure 1 (`figures/fig1_threat_score.png`): threat score against the number of events, for each
rule alone and with both rules on one login, over the four bands.*

![Figure 1](figures/fig1_threat_score.png)

### 6.3 Decision-tree benchmark

> *Claude draft (31 Dec), for Aly to rewrite in his own words. Facts from data dictionary
> section 7 and `logsight/tree_detector.py`.*

To see how much fixed thresholds leave on the table, we added a decision tree as a benchmark
beside R1 and R2, not as a replacement. Like the rules, it looks at each successful login and the
hour before it. It describes the login with six behaviour features:

| Feature | Meaning |
|---|---|
| `fails_user_ip_5min` | Password failures, same user and IP, in 5 minutes (R1's own signal) |
| `fails_user_ip_1h` | The same over an hour, so slow guessing still shows |
| `fails_user_any_ip_10min` | Failures for this account from any IP in 10 minutes |
| `failing_ips_user_10min` | How many different IPs those failures came from |
| `denies_ip_10min` | Firewall denials of this IP in 10 minutes (R2's own signal) |
| `seconds_since_last_fail` | Time since this account's most recent failure, from any IP |

The tree never sees user names, IP addresses or ports, because our generator would give the
answer away through them. It has a maximum depth of 4, so the whole tree can be read out loud. It
is trained on seeds 1-3 only, and it gets its labels only through `evaluation.read_attacks`. A
login raises a `DT` alert when at least half of the training logins in its leaf were attacks. The
alert's reason prints the if/else path through the tree. SHAP values (`[cite: SHAP source, Aly]`)
add an overall ranking of the features and a reason for each login.

## 7. Evaluation method

Sources: `docs/report_metrics_and_scoring.md` sections 1-2 and `docs/report_experiments.md` (owner:
Marwan; his draft from 14 Dec, written before any measurement).

### 7.1 What we count

We score in two units, because each answers a different question.

- **Per attack** (`evaluation.score`). An attack is *detected* (TP) when at least one alert shares
  an event with it, and *missed* (FN) when none does. An alert that shares no event with any attack
  is a *false positive* (FP). This is what an analyst cares about: was each intrusion noticed? It
  has no true negatives, because "an attack that did not happen" cannot be counted.
- **Per login** (`evaluation.login_level`). Every successful SSH login is one case: attack (it is
  the success line of an attack) or benign. A login is flagged when any alert's evidence contains
  it. This unit has true negatives (TN), so accuracy can be computed.

### 7.2 Formulas

$$\text{Precision} = \frac{TP}{TP + FP}$$

$$\text{Recall} = \frac{TP}{TP + FN}$$

$$F_1 = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$$

$$\text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN}$$

In words: precision is the share of alerts that were real; recall is the share of attacks that
were caught; F1 is their harmonic mean, which is low if either one is low; accuracy is the share of
all logins labelled correctly. A division by zero counts as 0, so a detector that raises no alerts
earns no precision.

**Worked example** (rules R1 + R2 on held-out seed 101): TP = 41, FP = 21, FN = 19.
Precision = 41 / 62 = 0.66. Recall = 41 / 60 = 0.68. F1 = 2 x 0.66 x 0.68 / (0.66 + 0.68) = 0.67.

**Why accuracy alone misleads.** A dataset has about 940 successful logins, of which 60 are attacks.
A detector that never raises an alert labels 880 of 940 correctly: accuracy 0.94 with recall 0. The
rules reach accuracy 0.96 while missing a third of the attacks. We therefore report accuracy for
completeness and judge the detectors on precision, recall and F1.

### 7.3 Tuning and held-out testing

The R1 thresholds (failure count N and window W) are swept on seeds 1-3 (N = 3 to 10, W = 1 to 15
minutes; R2 stays at D = 1, 600 s) and then frozen. Final results come from a single run on seeds
101-103. Choosing thresholds on test data is a known source of inflated results (Arp et al., 2022,
**not yet read**).

### 7.4 Latency

We time the pipeline from reading the two log files to saving alerts in SQLite, at about
**[updated in merge]** 2,000, 10,000 and 50,000 records, and report the median of five runs on one
named machine. Data generation and interpreter start-up are excluded. The smallest size is 2,000,
not 1,000, because the hard cases add 1,135 fixed records.

## 8. Results

Source: `docs/experiment_log.md` runs 1-4 (recorded 31 Dec at commit `38b5473`, run by Claude at
Aly's request), with the tables from `docs/report_detection.md` section 3 and the figure table in
`docs/report_metrics_and_scoring.md`. **[updated in merge]** `report_experiments.md` still says
"Results: pending".

> **TODO (Marwan, owner of experiments and results):** rewrite this section in your own words and
> check every number against `docs/experiment_log.md`.

### 8.1 Threshold sweep (tuning seeds 1-3, run 1)

| N | W | Precision | Recall | F1 |
|---|---|---|---|---|
| 3 | 300 s | 0.53 | 0.94 | 0.68 |
| 4 | 300 s | 0.72 | 0.87 | 0.79 |
| **5 (used)** | **300 s** | **0.67** | **0.69** | **0.68** |
| 6 | 300 s | 0.72 | 0.67 | 0.69 |
| 4 (best on tuning) | 360 s | 0.73 | 0.89 | 0.80 |

The full table (120 settings) is in `docs/experiment_log.md`. **[updated in merge]** The frozen
values are N = 5 and W = 300 s, the defaults. Section 9 explains why.

![Figure 5](figures/fig5_threshold_sweep.png)

*Figure 5: the rules' precision, recall and F1 as N changes (W = 5 min), tuning seeds 1-3.*

### 8.2 Held-out result (seeds 101-103, run 2)

We ran R1 and R2 with the frozen values N = 5 and W = 300 s on the held-out seeds 101-103, which
hold 180 attacks:

| Attacks caught | Attacks missed | False alerts | Precision | Recall | F1 |
|---|---|---|---|---|---|
| 122 | 58 | 63 | 0.66 | 0.68 | 0.67 |

**Where the errors come from.** Every error belongs to one of the four hard cases:

| Situation | What happened | Why |
|---|---|---|
| Slow brute force | 28 of 30 missed | Guesses 45-90 s apart rarely put 5 failures inside 300 s |
| Distributed brute force | 30 of 30 missed | R1 counts per IP, and no single IP reaches 5 |
| User who mistypes 5-6 times | 30 false alerts | It looks the same as fast guessing |
| Office sharing one IP (NAT) | 33 false alerts | R2 sees one address, not two people. In 3 of them an ordinary user's login was also involved |

The rules caught every ordinary brute-force and denied-then-login attack.

### 8.3 Rules compared with the decision tree (held-out seeds 101-103)

| Detector | Precision | Recall | F1 | Accuracy (per login) |
|---|---|---|---|---|
| R1 + R2 | 0.66 | 0.68 | 0.67 | 0.96 |
| Decision tree | 0.89 | 0.83 | 0.86 | 0.98 |
| Never alerting | - | 0 | - | 0.94 |

![Figure 2](figures/fig2_rules_vs_tree.png)

*Figure 2: rules against the decision tree on held-out seeds 101-103 (mean).*

**Leave one scenario out.** When one attack type is left out of training, the tree's recall drops
from 0.83 to 0.57 (brute force left out), 0.65 (denied then login), 0.67 (slow brute force) or 0.68
(distributed). The tree mostly catches attack types it has already seen.

![Figure 3](figures/fig3_leave_one_out.png)

*Figure 3: tree recall when one attack type is left out of training.*

**SHAP.** Mean absolute SHAP values: `fails_user_ip_5min` 0.040, `denies_ip_10min` 0.039,
`fails_user_any_ip_10min` 0.018, `fails_user_ip_1h` 0.011, `failing_ips_user_10min` 0.011,
`seconds_since_last_fail` 0.006. The tree relies most on the same two signals as R1 and R2.

![Figure 4](figures/fig4_shap_importance.png)

*Figure 4: which features the tree relies on (mean absolute SHAP value).*

### 8.4 Latency (run 3)

Machine: Lenovo 83DV, Intel Core i7-13650HX, 16 GB RAM, Windows 11, Python 3.12.10. Median of 5
runs, from reading the files to alerts saved in SQLite.

| Records requested | Events | Median | Min | Max |
|---|---|---|---|---|
| 2,000 | 1,970 | 0.14 s | 0.12 s | 0.23 s |
| 10,000 | 9,971 | 0.54 s | 0.45 s | 1.59 s |
| 50,000 | 49,986 | 5.47 s | 4.76 s | 6.96 s |

> **TODO (Marwan):** the planned latency figure is not drawn yet.

### 8.5 Real FortiGate lab (run 4)

Source: `data/lab/README.md`. **[updated in merge]** This check is new since the section drafts
were written.

A FortiGate-VM 7.4.14 (evaluation licence) ran in an isolated VMware lab with no internet and only
RFC 5737 addresses: a Windows host as the attacker (198.51.100.1), the FortiGate (port1
198.51.100.99, port3 192.0.2.1) and a Kali SSH server (192.0.2.10). The firewall policy allowed SSH
only and logged every session, including the implicit deny.

| Time (UTC) | What was done | Expected | LogSight |
|---|---|---|---|
| 15:12:07 | One clean SSH login | No alert | No alert |
| 15:14-15:16:01 | 6 wrong passwords, then the correct one | R1 | R1, score 45, medium |
| 15:27-15:28:49 | Blocked connection to port 23, then the correct password | R2 | R2, score 45, medium (18 denials) |

2 of 2 attacks were found, with 0 false alerts. 44 lines were read, giving 31 events and 13 skipped
lines (PAM and service messages). This is one small capture, not a benchmark. It shows that the
loaders and rules work on real FortiGate and OpenSSH logs.

## 9. Discussion

Source: `docs/report_detection.md` section 3. Owner: Eissa.

**Hard cases drive the score.** These four cases were built to be hard for the rules, so the
headline score depends on how many of them the generator adds.

**Choosing the threshold.** We kept N = 5 and W = 300 s although N = 4 and W = 360 s scored better.
The sweep was run after the code freeze, one day before submission, and changing the rule then was
too risky. Lowering N is future work. Part of the gain also comes from our generator: its ordinary
forgetful users fail only 1 to 3 times, so with W = 300 s, N = 4 adds no false alerts compared with
N = 5. Real users may fail 4 times, and then N = 4 would raise more false alerts than this table
shows.

**Compared with the decision tree.** On the same held-out seeds the tree reached precision 0.89,
recall 0.83 and F1 0.86. The rules score lower, but anyone can check their score by hand, and they
need no training data.

**False positives and alert fatigue.** A false alert costs an analyst time, and many of them can
hide a real one. `[cite]` LogSight does not remove these false alerts. It makes them quicker to
check: each alert states its reason and shows the original log lines.

## 10. Limitations and threats to validity

Sources: `docs/report_detection.md` section 4 (Eissa), `docs/report_pipeline_normalisation.md`
section 6 (Badrawy) and `docs/report_experiments.md` "Threats to validity" (Marwan).

**Detection** (Eissa):

- **Success from another IP.** If the attacker guesses from one address and logs in from another,
  R1 misses it.
- **Slow and distributed guessing.** See section 8.2. Counting failures per user across all
  addresses could help, but it could also raise more false alerts. We did not build it.
- **Forgotten passwords.** R1 cannot tell a forgetful user from an attacker.
- **Shared addresses.** R2 cannot tell two people behind one NAT address apart.
- **Same-second events.** The two logs share no line order, so R2 ignores a denial in the same
  second as the login.

**Ingestion** (Badrawy):

- We only read failed and accepted logins. Other SSH messages are skipped.
- A user name with a space in it is not read. The line is counted as skipped, but an attacker could
  use this to hide failed logins from the rules.
- The year of an SSH log is fixed in the code (2026). If we load a log from 2027 without changing it,
  the SSH events get the wrong year, and R2 finds nothing because the two logs are one year apart.
- We treat SSH times as UTC. This is true for our data, but many real servers use local time.
- Firewall lines have no host name, and SSH lines have no destination IP or port.
- IDs use line numbers, so if someone edits a log file, the IDs can change.
- IDs do not include the file name. Two SSH logs in one database would get the same IDs, so each
  run needs its own database file.
- We tried the FortiGate loader on one small lab log only.

**Evaluation** (Marwan, Eissa):

- **Circular evaluation.** The same team wrote the generator and the rules, and the scenarios were
  designed around the rule thresholds. Good scores partly show that the code matches our own
  design.
- **[updated in merge]** **Hard cases are our choice.** The four hard cases make the evaluation
  measure real misses and false positives. The headline score depends on how many of each the
  generator adds, so we report the per-scenario breakdown.
- **Base rate.** Attacks are far more common in this data than in real logs. At a realistic base
  rate the same false alarm rate would give much lower precision (Axelsson, 2000, **not yet read**).
- **Held-out seeds.** Seeds 101-103 were first scored on 16 December, when the rules were compared
  with the decision tree, so the final run was not a completely first look at them. N and W have
  not changed since then.
- **The tree learns our generator.** The leave-one-scenario-out test (section 8.3) shows the tree
  mostly catches attack types it was trained on, so its 0.86 is a best case on our own data.
- **[updated in merge]** **Real logs.** Apart from one small FortiGate lab capture (section 8.5),
  everything was tested on clean, synthetic logs (Arp et al., 2022, **not yet read**).

## 11. Conclusion and future work

> *Claude draft (31 Dec), for Aly to rewrite in his own words.*

Two explainable rules over SSH and firewall logs caught every ordinary brute-force and
denied-then-login attack in our held-out data. Every error came from one of the four hard cases:
slow and distributed guessing were missed, and users who mistype often and offices behind one NAT
address raised false alerts. Overall this gave precision 0.66, recall 0.68 and F1 0.67. A
decision tree scored higher (F1 0.86), but mainly on attack types it had already seen in training.
The rules need no training data, and an analyst can check each of their alerts by hand. A small
lab capture showed the same pipeline working on real FortiGate and OpenSSH logs.

These scores come from data we generated ourselves, so they show how the rules behave on the
situations we designed, not on a real network.

**Future work.**

- Lower N to 4 and W to 360 s, then re-test on new held-out seeds.
- Count failures per user across all addresses to catch distributed guessing, and measure the
  extra false alerts.
- Test on larger real log captures.

## 12. AI-use declaration

> *Claude draft (31 Dec), for the team to check and rewrite in its own words. Each member should
> also rewrite his own rows in `docs/ai_use_log.md` that are marked "Written by Claude at Aly's
> request".*

Each team member used Claude Code, an AI coding assistant, under UEL policy. It helped write
code and tests, which were written before the code. It also drafted documentation and sections of
this paper, guided the FortiGate lab set-up, and ran the experiments at the team lead's request.
Every number in the results comes from `docs/experiment_log.md`, which records the command and
commit behind it. The assistant did not supply references: every paper cited here was opened and
read by a team member. Each module's owner checked the AI-assisted work by running its tests and
can explain it in the viva. `docs/ai_use_log.md` records, for every pull request, what the
assistant did and how the member checked it.

## References

Only papers that a member has opened and read may stay. Status on 31 Dec: **0 of 9 read**. Aly's 3,
and the tree/XAI sources, are still missing.

- Alahmadi, B. A., Axon, L. and Martinovic, I. (2022). 99% False Positives: A Qualitative Study of
  SOC Analysts' Perspectives on Security Alarms. *31st USENIX Security Symposium*, 2783-2800.
- Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L.
  and Rieck, K. (2022). Dos and Don'ts of Machine Learning in Computer Security. *31st USENIX
  Security Symposium*, 3971-3988.
- Axelsson, S. (2000). The base-rate fallacy and the difficulty of intrusion detection. *ACM
  Transactions on Information and System Security*, 3(3), 186-205. doi:10.1145/357830.357849
- He, P., Zhu, J., Zheng, Z. and Lyu, M. R. (2017). Drain: An Online Log Parsing Approach with
  Fixed Depth Tree. *IEEE ICWS*, 33-40. doi:10.1109/ICWS.2017.13
- He, S., He, P., Chen, Z., Yang, T., Su, Y. and Lyu, M. R. (2021). A Survey on Automated Log
  Analysis for Reliability Engineering. *ACM Computing Surveys*, 54(6), 130.
  doi:10.1145/3460345
- Javed, M. and Paxson, V. (2013). Detecting stealthy, distributed SSH brute-forcing. *ACM CCS '13*,
  85-96. doi:10.1145/2508859.2516719
- Kotenko, I., Gaifulina, D. and Zelichenok, I. (2022). Systematic Literature Review of Security
  Event Correlation Methods. *IEEE Access*, 10, 43387-43420. doi:10.1109/ACCESS.2022.3168976
- Tariq, S., Baruwal Chhetri, M., Nepal, S. and Paris, C. (2025). Alert Fatigue in Security
  Operations Centres: Research Challenges and Opportunities. *ACM Computing Surveys*, 57(9), 1-38.
  doi:10.1145/3723158
- Zhu, J., He, S., Liu, J., He, P., Xie, Q., Zheng, Z. and Lyu, M. R. (2019). Tools and Benchmarks
  for Automated Log Parsing. *ICSE-SEIP*, 121-130. arXiv:1811.03509

## Appendix: other deliverables (submitted separately, not part of the paper)

- `README.md`: setup and usage.
- `docs/user_guide.md`: user guide (Badrawy).
- `docs/engineering_report_ingestion.md`: engineering report for ingestion (Badrawy).
- `docs/architecture.md`: also kept as its own document.
- `docs/data_dictionary.md`: schema, rules and file formats.
- `docs/experiment_log.md`: every run behind section 8.
- `docs/ai_use_log.md`, `docs/CONTRIBUTIONS.md`.
