"""Firewall CSV loader. Owner: Member 2.

Mapping rules: docs/data_dictionary.md section 3, Source B.
"""
from pathlib import Path

from logsight.schema import Event, IngestIssue


def load_firewall(path: Path) -> tuple[list[Event], list[IngestIssue]]:
    """Read a firewall CSV file (header on line 1). Returns (events, issues)."""
    raise NotImplementedError("Member 2: implement in branch m2/firewall-loader")
