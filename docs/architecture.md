# LogSight architecture

Owner: Abdullah Eissa (Member 3). DRAFT written with Claude on 30 Dec 2026 from the code on `main`;
Abdullah to check it against the code and rewrite it where needed.

## 1. The whole system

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

GitHub draws this diagram automatically. For the PDF report, take a screenshot of it on GitHub.

## 2. What happens in one run

1. `cli.py` checks that both log files exist.
2. Each loader turns its file into `Event` objects, plus an `IngestIssue` for every problem. The
   firewall loader also recognises a FortiGate traffic log and passes it to `fortigate_loader.py`.
   It was tried on one small log from a real FortiGate (`data/lab/README.md`).
3. `storage.py` saves the events and issues in SQLite.
4. `rules.py` gets the events and returns alerts. Each alert lists the IDs of its evidence.
5. `storage.py` saves the alerts and their evidence IDs (`alert_events` table).
6. `cli.py` prints the data-quality summary, then each alert with its original log lines.
7. The dashboard later reads the same SQLite file. Its export button calls `export.py`.

## 3. The parts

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

## 4. Design decisions

| Decision | Reason | Cost |
|---|---|---|
| One common `Event` format | The rules can compare SSH and firewall records without knowing either file format. | Fields only one source has are empty for the other. |
| Rules take a list of events, not a database | They can be tested with a few hand-made events. | All events must fit in memory. |
| Alerts store event IDs, not copies of log lines | The original record exists once, so the evidence cannot differ from the log. | Showing an alert needs a lookup by ID. |
| The answer key is a separate file | The rules cannot see the labels, so the scores are honest. Only `evaluation.py` opens it. | - |
| Event and alert IDs are built from the source and line number | The same input always gives the same IDs. | Editing a log file changes them. |
| SQLite in one file | It needs no server and works offline. | Not meant for many users at once. |

## 5. Safety limits

- Synthetic data and RFC 5737 addresses only.
- LogSight reads files. It never blocks, scans or contacts anything.
- Text from a log is not trusted, because an attacker chooses the username. SQL uses `?`
  placeholders, the dashboard shows log text as plain text, and the CSV export disarms cells that
  a spreadsheet would run as a formula.
- An alert is an indicator requiring analyst review, never proof of compromise.
