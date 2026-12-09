"""SSH auth log loader. Owner: Member 2.

Mapping rules: docs/data_dictionary.md section 3, Source A.
"""
from pathlib import Path

from logsight.schema import Event, IngestIssue


def load_ssh(path: Path) -> tuple[list[Event], list[IngestIssue]]:
    """Read a syslog-style SSH auth file.

    Returns (events, issues). A line whose action cannot be determined gives
    an IngestIssue and no event. A line with a missing or invalid field gives
    an event plus one issue per problem (data dictionary sections 4 and 5).
    """
    raise NotImplementedError("Member 2: implement in branch m2/ssh-loader")
