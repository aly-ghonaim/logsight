# LogSight: instructions for every team member's Claude Code

This is a university assessment project (CN5010, UEL/EUE). Four students build it,
each with their own Claude Code. Every student must pass an **individual oral viva**
on the code they own. Code the student cannot explain costs marks.

## How to write code here
- Prefer boring, readable code. Plain `for` loops over clever comprehensions or long
  pandas chains. No decorators, metaclasses or abstractions the task does not need.
- After writing a function, explain it in plain English: what it does, why it is
  shaped this way, and what breaks if it changes. Comment the threat model on
  detection logic, not the Python.
- Tests first: write the test, run it, see it fail, then implement. Run
  `python -m pytest` before every commit.
- Use only the libraries in `requirements.txt` plus the standard library. Ask the
  student before adding any dependency.
- Ask the student before any architectural decision (new file, schema change, new library).

## Sources of truth
- `docs/data_dictionary.md` defines every field, rule, severity value and file format.
  If code and the dictionary disagree, stop and tell the student.
- `logsight/schema.py` is the shared contract (owner: Member 1). Do not change it in a
  feature branch. Propose the change to the student instead.
- Keep the function signatures in the stub you were given unless the team agrees.

## Ownership: never edit another member's module without the student asking
- Member 1, Aly Ghoneim: `schema.py`, `generators/`, `cli.py`
- Member 2, Abdallah Elbadrawy: `ingestion/`, `storage.py`
- Member 3, Abdullah Eissa: `rules.py`, `export.py`
- Member 4, Marwan Rasim Ali: `evaluation.py`, `dashboard/`

## Safety (university rules, never break them)
- Synthetic or instructor-provided data only. No real personal or institutional data.
- IP addresses only from RFC 5737 ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24.
- Fully offline: no network calls, no scanning, no malware, no blocking or remediation.
- Only `evaluation.py` may read `ground_truth.csv`. Detection code never sees labels.
  The decision tree gets training labels only through `evaluation.read_attacks`, and only for training seeds 1 to 3.
- Alerts are "indicators requiring analyst review", never proof of compromise.

## Workflow
- Work on a branch `m<N>/<task>` and open a pull request. Never commit to `main` directly.
- Commit under the student's own name and email.
- Every PR adds a line to `docs/ai_use_log.md` in the student's own words: what Claude
  helped with and how the student checked and understood it.
- The plan and task cards are in `docs/PROJECT_PLAN.md`.
