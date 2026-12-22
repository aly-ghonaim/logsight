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
| 2026-12-22 | Aly | Team log `docs/TEAM_LOG.md` (what is left per member, dated change log) | Written with Claude Code from git history, PR state and Aly's decisions | DRAFT by Claude, Aly to rewrite in his own words before merge: Claude updated the log at each change and checked every row against git and the open PRs. |
