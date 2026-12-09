"""Command-line entry point. Owner: Member 1.

Usage (once the modules exist):
    python -m logsight.cli run --ssh FILE --firewall FILE --db FILE

Loads both sources, stores them, runs the rules, and prints the
data-quality summary followed by the alerts.
"""


def main() -> None:
    raise NotImplementedError("Member 1: wire loaders -> storage -> rules -> report")


if __name__ == "__main__":
    main()
