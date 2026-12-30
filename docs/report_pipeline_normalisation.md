# Pipeline and normalisation method, and reproducibility

*Report section for the final paper. Owner: Badrawy (Member 2: `ingestion/`, `storage.py`).*

## 1. What this part of the system does

LogSight reads two log sources that look nothing alike: a syslog-style SSH authentication log
(free text) and a firewall connection log (CSV). The detection rules need to compare them on the
same timeline, so the first job of the pipeline is to turn every line from either source into
one common record, the `Event` (data dictionary section 2). The pipeline has three steps:

1. **Load:** `load_ssh` and `load_firewall` read one file each and return a list of events and a
   list of ingest issues.
2. **Store:** `storage.save` writes both lists into one SQLite file (tables `events` and
   `ingest_issues`). Alerts from the rules are stored later in `alerts` and `alert_events`.
3. **Report:** `storage.quality_summary` counts what was read, kept and lost, so an analyst can
   see how much to trust the alerts.

Only the Python standard library is used in this part (`re`, `csv`, `ipaddress`, `datetime`,
`json`, `sqlite3`), so it runs offline with nothing extra to install.

## 2. Normalisation method

### 2.1 One schema for both sources

Every event has the same fields whatever its source: a deterministic `event_id`, the source type,
file and line number, the original line (`raw_record`), a UTC timestamp, a category, an action,
and the fields that only some sources have (`username`, `src_ip`, `dst_ip`, ports, `host`,
`auth_method`). Fields that no rule uses (the SSH process ID, the firewall protocol and byte
counts) go into one JSON field, `extra`, so the main schema stays small.

The action is a closed list (`login_failed`, `login_success`, `allowed`, `denied`), held in an
`Enum`. A spelling mistake in a loader then fails straight away instead of quietly producing an
action that no rule matches.

### 2.2 SSH log

Each SSH line is matched against one regular expression that only accepts the two messages the
rules need: `Failed password|publickey for ...` and `Accepted password|publickey for ...`. From
the match we take the user name, the optional `invalid user` marker, the source IP and port, the
authentication method and the process ID. The part before the match gives the timestamp and the
host name.

Two details caused real problems and are handled on purpose:

- **Syslog dates have no year and the day can be space-padded** (`Nov  4`). Splitting the
  header on whitespace handles the padding. The year comes from one constant, `LOGSIGHT_YEAR`,
  instead of being guessed.
- **Month names are read from a fixed table, not with `strptime("%b")`.** `%b` depends on the
  computer's language setting, so the same file could parse on one team member's laptop and fail
  on another set to Arabic. A fixed table gives the same answer everywhere.

### 2.3 Firewall CSV

The firewall file is read with the `csv` module, one line at a time, so every event can keep its
exact original line as `raw_record`. The header is line 1, so the first data row is record 2. The
file is opened as `utf-8-sig`, which removes the byte-order mark that Excel adds; without this
the first column is read as `\ufefftimestamp` and every timestamp looks missing. Timestamps must
match exactly `%Y-%m-%dT%H:%M:%SZ`. We do not use a library that guesses the format, because a
wrong guess would silently move an event in time and break the correlation between sources.

### 2.4 Why everything is converted to UTC

Rule R2 links a firewall denial to a later SSH login. That only works if both timestamps are on
the same clock. Storing every time as ISO 8601 UTC removes time-zone and daylight-saving
differences. Because the timestamps are fixed-width ISO strings, sorting them as text also sorts
them in time, which keeps the SQL simple.

### 2.5 Bad data is flagged, not dropped

The brief asks for a data-quality summary, so a bad line must leave a trace. We use two cases
(data dictionary sections 4 and 5):

| Case | Example | What happens |
|---|---|---|
| The action cannot be worked out | `Connection closed by ...`, firewall action `dropped` | **No event.** One ingest issue (`line unrecognised` or `event_action unrecognised`). The line is counted as skipped. |
| The action is clear but a field is missing or invalid | IP `999.1.1.1`, timestamp `not-a-time` | **The event is kept**, the bad field is stored as null, and one ingest issue is written per problem. |

IP addresses are checked with Python's `ipaddress` module. A bad field is stored as null rather
than as the broken text, so that `Event.is_complete()` returns False and the rules skip that
event. The broken text is not lost: it is still in `raw_record`, and the issue row records which
field was wrong.

A user name is stored exactly as it was logged, including capitals and characters such as quotes
(data dictionary section 2). We do not "clean" it, because the raw value is evidence. The rules
compare user names in lower case, so `DEPLOY` and `deploy` still match.

## 3. Storage

All data goes into one SQLite file. Four design choices matter:

- **Parameterised SQL only.** Every query uses `?` placeholders, and the SQL text itself is
  fixed (no f-strings). Log lines come from outside the system, so a line containing SQL, such
  as a user name like `x');DROP/**/TABLE/**/events;--`, must be stored as plain data. A test feeds such
  a line through the loader and storage and checks it comes back unchanged. Another test fails if
  anyone builds SQL with an f-string again.
- **Deterministic IDs.** `event_id` is `source_type:line_number`, for example `ssh_auth:8`.
  Running the pipeline twice gives the same IDs, so `INSERT OR REPLACE` updates instead of
  duplicating, and the evaluation can join alerts to the ground truth by ID.
- **One transaction per save.** Either all events and issues are saved or none are.
- **Bulk inserts.** `executemany` sends all rows in one call. On our test machine, saving 50,000
  events took 0.17 seconds (median of 5 runs, table 2).

Alerts are stored in `alerts`, and the events behind each alert in `alert_events` with their
order, so the dashboard and the report can always show the original log lines that caused an
alert.

## 4. Results

**Table 1. Pipeline output.** Sample files are the hand-written fixtures in `data/samples/`;
seeds 1-3 are datasets from the project generator (`benign_count=720`).

| Input | SSH lines | Firewall rows | Events created | Lines skipped | Issues |
|---|---|---|---|---|---|
| Sample files | 10 | 5 | 13 | 2 | 4 (1 unrecognised line, 1 unrecognised action, 1 invalid IP, 1 invalid timestamp) |
| Generator seed 1 | 1,766 | 1,521 | 3,287 | 0 | 0 |
| Generator seed 2 | 1,737 | 1,521 | 3,258 | 0 | 0 |
| Generator seed 3 | 1,735 | 1,519 | 3,254 | 0 | 0 |

On the sample files every bad line was caught and reported, and no good line was lost. The
generated datasets contain only well-formed lines, so they produce no issues. This means the
data-quality path is tested by the samples and the unit tests, not by the generated data.

**Table 2. Speed** (median of 5 runs; cloud test machine, Intel Xeon 2.30 GHz, 2 cores,
Python 3.13.18, SQLite 3.53.1).

| Step | 1,000 events | 10,000 events | 50,000 events |
|---|---|---|---|
| `storage.save` | 0.007 s | 0.032 s | 0.169 s |
| `load_ssh` (50,000 identical lines) | | | 0.62 s |

Parsing costs more than storing: reading 50,000 SSH lines took about 0.6 seconds. Both are well
inside the plan's target of "50,000 events in a few seconds". A test (`test_saving_50k_events_takes_a_few_seconds`)
fails if saving 50,000 events ever takes 5 seconds or more.

## 5. Reproducibility

Someone with a fresh clone should get the same events, the same IDs and the same counts. These
choices make that possible:

| Choice | Why it helps |
|---|---|
| Deterministic `event_id` from source and line number | Same input, same IDs; alerts and ground truth join on them. |
| Fixed year constant `LOGSIGHT_YEAR` | The result does not depend on the date the code is run. |
| Explicit timestamp formats and a fixed month table | The result does not depend on the computer's language or locale. |
| `detection_time` taken from the log, not the clock | Alerts are the same on every run. |
| Seeded generator; tuning seeds 1-3, held-out seeds 101-103 | Anyone can rebuild the exact datasets; thresholds are not tuned on the test data. |
| Standard library only in this part; pinned `requirements.txt` | No hidden version differences. |
| Tests in `tests/test_loaders.py` and `tests/test_storage.py` | Expected counts for the sample files are checked on every run. |

We checked this directly: loading the same generated file twice gave identical event IDs and
timestamps on seeds 1, 2 and 3.

## 6. Limitations

- **Only two SSH messages are understood.** Other sshd messages (for example disconnects or
  key-exchange errors) are counted as skipped lines, not used.
- **User names with spaces are not parsed.** A failed login for a name containing a space is
  counted as an unrecognised line, so the rules never see it. An attacker could use this to hide
  some failed attempts.
- **No year rollover.** Because syslog has no year, a log that runs from 31 December into
  1 January would be placed in the wrong year.
- **Time zone is assumed.** The SSH times are treated as UTC because our data is synthetic and
  we know it is UTC. Real servers often log local time.
- **Visibility gaps.** Firewall records have no host name, and SSH records have no destination IP
  or port. The quality summary states both.
- **Synthetic data only.** The generator produces clean lines, so real-world messiness (mixed
  formats, truncated lines, other encodings) has only been tested with small hand-made files.
- **Line numbers as IDs.** If a file is edited and reloaded, line numbers can shift and IDs can
  point to different lines. The pipeline assumes log files are read as they are.
