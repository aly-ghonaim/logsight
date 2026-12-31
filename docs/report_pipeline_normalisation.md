# Pipeline, normalisation and reproducibility

Owner: Badrawy (Member 2, `ingestion/` and `storage.py`)

## 1. Overview

LogSight reads an SSH log, which is free text, and a firewall log, which is a CSV file. The rules
need to compare the two, so we first turn every line into the same kind of record, called an
`Event`.

1. `load_ssh` and `load_firewall` read the files. Each returns a list of events and a list of
   issues.
2. `storage.save` writes both lists to a SQLite file.
3. `storage.quality_summary` counts what was read, what was stored and what was skipped.

This part only uses the Python standard library and works offline.

## 2. Normalisation

### 2.1 The event format

Both sources use the same fields: an ID, the source file and line number, the original line, the
time, the action, and the user, IP addresses and ports if the log has them. Fields that no rule
needs, such as the SSH process ID, are kept together in one JSON field called `extra`.

The action can only be `login_failed`, `login_success`, `allowed` or `denied`. It is an `Enum`,
so a typing mistake in the code gives an error.

### 2.2 SSH log

We use one regular expression that matches failed and accepted logins, by password or by public
key. It gives us the user name, IP address, port, login method and process ID. The time and host
name come from the start of the line.

- Syslog does not write the year, so we take it from a constant, `LOGSIGHT_YEAR`.
- A one-digit day has an extra space (`Nov  4`), and the loader accepts that.
- Month names come from a small table in the code. Python's `%b` depends on the language of the
  computer, so it could fail on a laptop that is not set to English.

### 2.3 Firewall log

We read the CSV line by line so we can keep each original line. The header is line 1, so the data
starts at line 2. Excel can add a hidden byte-order mark at the start of a file, and the loader
removes it. If it stayed, the `timestamp` column would not be found.

### 2.4 Time

All times are stored in UTC, for example `2026-11-24T14:22:01Z`. Rule R2 compares firewall times
with SSH times, so both have to be on the same clock. We only accept one exact format per source.
If a program guessed the format and got it wrong, the event would move in time and the rules could
miss it.

### 2.5 Bad lines

| Case | Example | Result |
|---|---|---|
| We cannot tell what happened | `Connection closed by ...`, or firewall action `dropped` | No event, one issue. The line counts as skipped. |
| We know what happened, but a field is wrong or missing | IP `999.1.1.1`, or time `not-a-time` | The event is stored with that field empty, plus one issue. |

If the empty field is one the rules need, they skip the event. The original line is always kept
with the event, so the wrong value can still be checked. User names are stored exactly as they
appear in the log, and the rules ignore capital letters when they compare them.

## 3. Storage

- **SQL placeholders.** Every value goes into SQL through a `?`. An attacker can choose the user
  name that appears in the log, so it could contain SQL. We tested this with the user name
  `x');DROP/**/TABLE/**/events;--` and it was stored as normal text.
- **Event IDs.** The ID is the source and the line number, for example `ssh_auth:8`. Loading the
  same file again replaces the rows and does not add copies.
- **Transactions.** If saving events fails halfway, nothing from that save is kept.
- **Alerts.** Each alert is saved with the IDs of its events, so we can always show the log lines
  behind it.

## 4. Results

**Table 1. Lines read and stored.** The seeds are datasets made by our generator.

| Input | SSH lines | Firewall rows | Events | Skipped | Issues |
|---|---|---|---|---|---|
| Sample files | 10 | 5 | 13 | 2 | 4 |
| Seed 1 | 1,766 | 1,521 | 3,287 | 0 | 0 |
| Seed 2 | 1,737 | 1,521 | 3,258 | 0 | 0 |
| Seed 3 | 1,735 | 1,519 | 3,254 | 0 | 0 |

The four issues in the sample files are an unknown SSH message, an unknown firewall action, an
invalid IP and an invalid time. The generator only makes clean lines, so bad lines are only tested
by the sample files and the unit tests.

**Table 2. Speed.** Median of 5 runs on a cloud machine (Intel Xeon 2.30 GHz, 2 cores,
Python 3.13).

| Step | 1,000 | 10,000 | 50,000 |
|---|---|---|---|
| Save events | 0.007 s | 0.032 s | 0.169 s |
| Read SSH lines | not measured | not measured | 0.62 s |

## 5. Reproducibility

- The same file gives the same event IDs and times. We loaded seeds 1, 2 and 3 twice to check.
- The year is fixed in the code, so the result does not depend on today's date.
- The time of an alert comes from the log.
- The generator uses seeds, so anyone can make the same datasets again.
- Library versions are fixed in `requirements.txt`.
- The tests check the expected counts for the sample files.

## 6. Limitations

- We only read failed and accepted logins. Other SSH messages are skipped.
- A user name with a space in it is not read. The line is counted as skipped, but an attacker could
  use this to hide failed logins from the rules.
- A log that goes from 31 December to 1 January will get the wrong year.
- We treat SSH times as UTC. This is true for our data, but many real servers use local time.
- Firewall lines have no host name, and SSH lines have no destination IP or port.
- IDs use line numbers, so if someone edits a log file, the IDs can change.
- IDs do not include the file name. Two SSH logs in one database would get the same IDs, so each run
  needs its own database file.
- We only used synthetic data.
