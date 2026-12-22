# AI use log

Declared under UEL policy. Update with every PR.

| Date | Member | Component | AI assistance | What the member did to understand, change and verify it |
|---|---|---|---|---|
| 2026-12-01 | Aly | Data dictionary, sample logs, repo skeleton | Drafted with Claude Code | Pending: Aly to review each decision and be able to explain it in the viva. |
| 2026-12-02 | Aly | Synthetic generator + tests | Written with Claude Code, tests first | Pending: Aly to walk through each scenario builder and the line-numbering logic. |
| 2026-12-09 | Aly | `schema.py`, module stubs, test fixtures, `CLAUDE.md`, project plan | Written with Claude Code | Pending: Aly to explain the frozen dataclasses, `is_complete()` and the stub contracts. |
| 2026-12-12 | Aly | `cli.py` + `tests/test_cli.py` | Written with Claude Code, tests first (fakes replace the other modules) | Pending: Aly to explain run(), format_report() and the input-file check. |
| 2026-12-14 | Abdullah | `rules.py` (R1, R2, severity, reasons) + tests | Written with Claude Code, tests first | i ran the tests and learned how the rules work |
| 2026-12-14 | Marwan | `score()` in `evaluation.py` + `tests/test_evaluation.py` | Written with Claude Code, tests first | Pending: Marwan to explain attack-level scoring and the divide-by-zero choice in his own words. |
| 2026-12-14 | Abdallah | SSH and firewall loaders, `storage.py`, quality summary + tests | Written with Claude Code, tests first | Pending: Abdallah to explain the parsing, flag-not-drop and the SQL placeholders in his own words. |
| 2026-12-15 | Aly | Presentation polish (`docs/presentation/`), new dataset slide, team guide with section 3.10 on our dataset (`docs/LogSight_Team_Guide.pdf`) | Polished with Claude Code from the team's own slides | Pending: Aly to explain, in Aly's own words, why we used synthetic data and the plan for a real dataset. |
| 2026-12-22 | Aly | Four hard cases in `generators/generate.py` (two benign look-alikes, slow and distributed brute force) + generator tests; evaluation test counts attacks instead of a fixed 40; data dictionary section 9 | Written with Claude Code, tests first | Pending: Aly to explain, in his own words, why each hard case fools R1 or R2 and how he checked the new scores. |
| 2026-12-22 | Aly | `tree_detector.py` (decision tree benchmark, tree-path reasons, leave-one-scenario-out test; `skip` option in the generator) + `tests/test_tree_detector.py`; `DT` row in the data dictionary; training-labels rule in `CLAUDE.md`; scikit-learn in `requirements.txt` | Written with Claude Code, tests first | Pending: Aly to explain, in his own words, the six features, why usernames/IPs/ports are left out, and why the 0.86 F1 is a best case. |
