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
| 2026-12-22 | Aly | Critical severity band (80 or above) in `rules.py` (Eissa's module, at Aly's request), data dictionary section 8, schema comment + test | Written with Claude Code, tests first | DRAFT by Claude, Aly to rewrite in his own words before merge: Claude wrote the critical band and an edge test (scores 39-100 map to the right bands); 60 tests pass, 88 with #12. Eissa still to review `severity_band()`. |
