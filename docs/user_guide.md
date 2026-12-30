# LogSight user guide

LogSight reads an SSH authentication log and a firewall log, stores them in one SQLite file,
checks them with two detection rules, and prints a data-quality summary and the alerts with the
original log lines behind them. It runs fully offline.

Every alert is an **indicator requiring analyst review**, not proof of compromise.

## 1. Install (Windows)

You need Python 3.12 and Git.

```
git clone https://github.com/aly-ghonaim/logsight.git
cd logsight
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m pytest
```

All tests should pass. On macOS or Linux use `python3.12 -m venv .venv` and `.venv/bin/...`.

## 2. Run it on the sample logs

```
.venv\Scripts\python -m logsight.cli run --ssh data/samples/ssh_sample.log --firewall data/samples/firewall_sample.csv --db out.db
```

| Option | Meaning |
|---|---|
| `--ssh` | SSH authentication log (syslog text) |
| `--firewall` | Firewall log (CSV with a header row) |
| `--db` | SQLite file to write. It is created if it does not exist. |

If an input file does not exist, the program stops with a "file not found" message.

## 3. Run it on a generated dataset

```
.venv\Scripts\python -m logsight.generators.generate --seed 1 --out data/generated/seed1
.venv\Scripts\python -m logsight.cli run --ssh data/generated/seed1/ssh_auth.log --firewall data/generated/seed1/firewall.csv --db seed1.db
```

The same seed always gives the same files. `ground_truth.csv` holds the answers for the
evaluation; the detection code never reads it.

## 4. Reading the data-quality summary

The report starts with this block (sample files):

```
== Data quality ==
lines_read: 15
events_created: 13
lines_skipped: 2
issues: {'event_action unrecognised': 1, 'line unrecognised': 1, 'src_ip invalid': 1, 'timestamp_utc invalid': 1}
visibility_limits: ['firewall records have no host', 'SSH records have no destination IP or port']
```

| Line | Meaning |
|---|---|
| `lines_read` | Log lines (blank lines are ignored). Equals events created plus lines skipped. |
| `events_created` | Lines turned into events and stored. |
| `lines_skipped` | Lines with no event, because the action could not be worked out. |
| `issues` | Problems by field and type. An event with an issue is still stored, but if a required field is missing the rules skip it. |
| `visibility_limits` | What the sources cannot show at all. |

Issue types:

| Issue | What it means | Example |
|---|---|---|
| `line unrecognised` | SSH message is not a failed or accepted login | `Connection closed by ...` |
| `event_action unrecognised` / `missing` | Firewall action is not `allowed` or `denied`, or is empty | `dropped` |
| `src_ip invalid`, `dst_ip invalid` | Not a valid IP address | `999.1.1.1` |
| `timestamp_utc invalid` / `missing` | Time not in the expected format, or empty | `not-a-time` |
| `dst_port invalid` | Port is not a number | `ssh` |
| `<column> missing` | Value or whole column absent in the CSV | file without `dst_ip` |

If many lines are skipped or many fields are invalid, check that the input files are in the
formats below before trusting the alerts.

## 5. Reading the alerts

After the summary, each alert shows its severity and score, the rule (`R1` or `R2`), the
detection time (the time of the successful login in the log, not the time you ran the program),
a plain-English reason, and the original log lines that caused it, each with its event ID.

- **R1:** several failed logins for one user from one IP within a short window, followed by a
  successful login.
- **R2:** firewall denials from an IP, followed by a successful SSH login from the same IP.

The thresholds and severity points are in `docs/data_dictionary.md` sections 7 and 8.

### Dashboard

The dashboard shows the same summary and alerts from the SQLite file. Run the CLI first, then:

```
.venv\Scripts\python -m streamlit run logsight/dashboard/app.py
```

Type the path of the file you gave to `--db` (for example `out.db`) in the **SQLite database** box.
The box starts with `logsight.db`.

## 6. Input formats

**SSH log**, one line per event, for example:

```
Nov 24 14:22:01 webserver sshd[4821]: Failed password for invalid user admin from 192.0.2.45 port 51234 ssh2
Nov 24 14:22:30 webserver sshd[4827]: Accepted password for deploy from 192.0.2.45 port 51246 ssh2
```

The year is not in the log; it comes from `LOGSIGHT_YEAR` in `logsight/config.py` (2026). Times
are treated as UTC.

**Firewall CSV**, with this header on line 1:

```
timestamp,src_ip,dst_ip,dst_port,protocol,action,bytes_sent,bytes_received
2026-11-24T14:20:30Z,192.0.2.45,203.0.113.10,22,tcp,denied,0,0
```

Timestamps must be ISO 8601 UTC with a `Z`. A byte-order mark at the start (added by Excel) is
handled.

Only synthetic data with documentation IP ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) may be used in this project.

## 7. Looking inside the database

The SQLite file has four tables: `events`, `ingest_issues`, `alerts` and `alert_events` (the
event IDs behind each alert). Any SQLite viewer can open it, or from Python:

```
.venv\Scripts\python -c "import sqlite3; c = sqlite3.connect('out.db'); print(c.execute('select count(*) from events').fetchone())"
```

Running the program again on the same files with the same `--db` replaces the stored events
instead of duplicating them, because event IDs come from the file and line number.

## 8. Problems and fixes

| Problem | Fix |
|---|---|
| `file not found` | Check the paths given to `--ssh` and `--firewall`. |
| Every firewall row is skipped with `event_action missing` | The file is not the firewall CSV (for example `ground_truth.csv` was given), or the `action` column is missing. |
| Every timestamp is `invalid` | Firewall times must look like `2026-11-24T14:20:30Z`; SSH times like `Nov 24 14:20:30`. |
| `py -3.12` not found | Install Python 3.12 from python.org and tick "Add to PATH". |
