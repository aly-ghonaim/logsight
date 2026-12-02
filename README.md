# LogSight: P5 Mini-SIEM (CN5010)

A defensive, fully offline log ingestion and event-correlation tool built for a
university module. It reads **synthetic** SSH auth logs and firewall logs,
maps them to one common event schema, and raises explainable alerts.

Alerts are indicators requiring analyst review, never proof of compromise.

**Safety:** synthetic data only, RFC 5737 documentation IP ranges only, no
network access at runtime, no malware, no blocking or remediation.

Status: foundations. See `docs/data_dictionary.md` for the schema and rules.
Setup and usage instructions will be added once the pipeline runs.
