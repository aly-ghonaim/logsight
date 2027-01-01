# Engineering report: ingestion and storage

Owner: Badrawy (Member 2)

This is how my code is built and tested. The method and the results are in section 5 of
`paper_draft.md`.

## 1. Files

| File | Job | Tests |
|---|---|---|
| `logsight/ingestion/ssh_loader.py` | Reads the SSH log | `tests/test_loaders.py` |
| `logsight/ingestion/firewall_loader.py` | Reads the firewall CSV, and sends a FortiGate log to the next file | `tests/test_loaders.py` |
| `logsight/ingestion/fortigate_loader.py` | Reads a FortiGate traffic log | `tests/test_fortigate.py` |
| `logsight/storage.py` | Saves and loads everything in SQLite, and counts data problems | `tests/test_storage.py` |

## 2. How it connects to the other parts

| Function | Input | Output | Used by |
|---|---|---|---|
| `load_ssh`, `load_firewall` | One log file | A list of events and a list of issues | The CLI, the evaluation and the decision tree |
| `save` | Events and issues | Rows in SQLite | The CLI and the evaluation |
| `load_events`, `load_alerts` | The SQLite file | Events and alerts | The dashboard |
| `save_alerts` | Alerts from the rules | Rows in SQLite | The CLI and the evaluation |
| `quality_summary` | The SQLite file | Counts for the report | The CLI and the dashboard |

Both loaders return the same two lists. To add another log, we write one more loader that returns
the same two lists.

## 3. Database

| Table | One row is | Key |
|---|---|---|
| `events` | One log record | `event_id` |
| `ingest_issues` | One problem on one line | Source, file, line, field and problem together |
| `alerts` | One alert | `alert_id` |
| `alert_events` | One event behind one alert | `alert_id` and `event_id` |

`alert_events` has a `position` column, so the events of an alert come back in the same order.

## 4. When the input is bad

| Problem | What the code does |
|---|---|
| Empty file | Returns two empty lists |
| A line it does not understand | One issue, no event |
| A wrong or missing field | The event is stored with that field empty, plus one issue |
| A missing CSV column | Every row gets an issue for that column |
| SQL inside a user name | Saved as normal text, because values go in through `?` |
| An error while saving events | Nothing from that save is kept |

If a log file does not exist, the CLI stops with a message before the loaders run.

## 5. Data quality

The CLI prints the quality summary first, then the alerts. Lines read = events created + lines
skipped. Blank lines are not counted.

## 6. What the logs cannot show

- Firewall records have no host name.
- SSH records have no destination IP or port.
- The firewall CSV has no source port. A FortiGate log has one.
- The loaders trust the time in the log. If the clock was wrong, the event time is wrong.

## 7. Known problems

- A user name with a space is not read, so the line is skipped.
- The whole file is read into memory, so a very large log could be a problem.
- Two different files with the same line numbers give the same event IDs. Use a new `--db` file for
  each pair of logs.
- The year of an SSH log comes from `LOGSIGHT_YEAR` (2026). A log from 2027 gets the wrong year until
  we change it.
- We tried the FortiGate loader on one small lab log only.
