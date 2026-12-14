"""Command-line entry point. Owner: Member 1.

Usage:
    python -m logsight.cli run --ssh FILE --firewall FILE --db FILE

Loads both sources, stores them, runs the rules, and prints the
data-quality summary followed by the alerts.
"""
import argparse
from pathlib import Path

from logsight import storage
from logsight.ingestion.firewall_loader import load_firewall
from logsight.ingestion.ssh_loader import load_ssh
from logsight.rules import run_rules
from logsight.schema import Alert, Event


def run(ssh_path: Path, firewall_path: Path, db_path: Path) -> str:
    """Run the whole pipeline once and return the report as text."""
    ssh_events, ssh_issues = load_ssh(ssh_path)
    firewall_events, firewall_issues = load_firewall(firewall_path)
    events = ssh_events + firewall_events
    issues = ssh_issues + firewall_issues

    storage.save(db_path, events, issues)
    alerts = run_rules(events)
    storage.save_alerts(db_path, alerts)

    return format_report(storage.quality_summary(db_path), alerts, events)


def format_report(summary: dict, alerts: list[Alert], events: list[Event]) -> str:
    """Build the printed report: data-quality summary first, then every alert with
    its reason and the original log lines that caused it.
    """
    lines = ["== Data quality =="]
    for key, value in summary.items():
        lines.append(f"{key}: {value}")

    lines.append("")
    lines.append(f"== Alerts ({len(alerts)}) ==")
    lines.append("Each alert is an indicator requiring analyst review, not proof of compromise.")

    # Look up events by ID so each alert can show its supporting raw records.
    events_by_id = {}
    for event in events:
        events_by_id[event.event_id] = event

    for alert in alerts:
        lines.append("")
        lines.append(f"[{alert.severity.upper()} {alert.severity_score}] "
                     f"{alert.rule_id} at {alert.detection_time}")
        lines.append(f"  {alert.reason}")
        for event_id in alert.matched_event_ids:
            event = events_by_id.get(event_id)
            if event is None:
                # An alert pointing at an event we don't have is a bug; show it, don't hide it.
                lines.append(f"    {event_id}: (record not found)")
            else:
                lines.append(f"    {event_id}: {event.raw_record}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="logsight", description="LogSight mini-SIEM")
    commands = parser.add_subparsers(dest="command", required=True)
    run_parser = commands.add_parser("run", help="load both logs, run the rules, print alerts")
    run_parser.add_argument("--ssh", type=Path, required=True, help="SSH auth log file")
    run_parser.add_argument("--firewall", type=Path, required=True, help="firewall CSV file")
    run_parser.add_argument("--db", type=Path, required=True, help="SQLite file to write")
    args = parser.parse_args(argv)

    # Check the inputs exist before doing any work, so the user gets one clear message.
    for path in (args.ssh, args.firewall):
        if not path.is_file():
            parser.error(f"file not found: {path}")

    print(run(args.ssh, args.firewall, args.db))


if __name__ == "__main__":
    main()
