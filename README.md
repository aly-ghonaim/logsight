# LogSight: P5 Mini-SIEM (CN5010)

A defensive, fully offline log ingestion and event-correlation tool built for a
university module. It reads **synthetic** SSH auth logs and firewall logs,
maps them to one common event schema, and raises explainable alerts.

Alerts are indicators requiring analyst review, never proof of compromise.

**Safety:** synthetic data only, RFC 5737 documentation IP ranges only, no
network access at runtime, no malware, no blocking or remediation.

See `docs/data_dictionary.md` for the schema and rules.

## Setup

Needs Python 3.12. From the repository folder:

```
python -m venv .venv
.venv\Scripts\activate          (Windows)
source .venv/bin/activate       (macOS / Linux)
pip install -r requirements.txt
python -m pytest
```

## Usage

1. Generate a synthetic dataset (same seed, same files):

   ```
   python -m logsight.generators.generate --seed 1 --out data/generated
   ```

   This writes `ssh_auth.log`, `firewall.csv` and `ground_truth.csv`. Only the
   evaluation code reads `ground_truth.csv`.

2. Run the pipeline: load both logs, save events to SQLite, run the rules and
   print each alert with its raw records:

   ```
   python -m logsight.cli run --ssh data/generated/ssh_auth.log --firewall data/generated/firewall.csv --db data/logsight.db
   ```

Generated data and `.db` files are ignored by git.
