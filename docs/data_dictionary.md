# LogSight Data Dictionary (v0.1, schema frozen once all four members sign off)

This file is the single source of truth for field names, allowed values, rule
parameters and file formats. If code and this file disagree, fix one of them
in the same PR.

## 1. Global conventions

| Topic | Decision | Why |
|---|---|---|
| Timezone | All timestamps are **UTC**, stored as ISO 8601 (`2026-11-24T14:22:01Z`). | One timezone removes DST and offset bugs. All data is synthetic, so we know the true zone. |
| Syslog year | Syslog lines have no year. The year comes from one constant, `LOGSIGHT_YEAR`, in the config module. | Avoids guessing. Limitation: logs spanning 31 Dec to 1 Jan are not supported. |
| IP addresses | RFC 5737 documentation ranges only: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`. | Safety: no real routable address can appear. |
| Timestamp parsing | Explicit format strings per source. No guessing library. | A wrong guess silently corrupts correlation. |
| Missing or bad fields | The event is **stored and flagged**, not dropped (see section 5). | The brief requires a data-quality summary. |
| Offline | The application reads local files only and makes no network connections. | University safety rule. |

## 2. `events` table (the common event schema)

| Field | Type | Nullable | Meaning |
|---|---|---|---|
| `event_id` | text, primary key | no | `source_type:source_record_id`, for example `ssh_auth:17`. Deterministic, so reruns give the same IDs. |
| `source_type` | text | no | `ssh_auth` or `firewall`. |
| `source_file` | text | no | File name the record came from. |
| `source_record_id` | integer | no | 1-based line number in that file. For CSV, the header is line 1. |
| `raw_record` | text | no | The original line, verbatim. Never modified. |
| `timestamp_utc` | text (ISO 8601) | yes | Normalised time. Null if the timestamp was missing or invalid. |
| `event_category` | text | no | `authentication` or `network_connection`. Derived from `source_type` in one place. |
| `event_action` | text (enum) | no | `login_failed`, `login_success`, `allowed`, `denied`. Loaders reject any other value. |
| `username` | text | yes | Exactly as logged (case preserved). Null for firewall events. Rules compare case-insensitively. |
| `src_ip` | text | yes | Source IP, validated with Python's `ipaddress` module. |
| `dst_ip` | text | yes | Destination IP. Null for SSH (not in the log line). |
| `src_port` | integer | yes | Client port. SSH and FortiGate. Null for the firewall CSV. |
| `dst_port` | integer | yes | Destination port. Firewall only. SSH is not given 22 because the log does not say it. |
| `host` | text | yes | Server name from the syslog line. Null for firewall (visibility gap, reported in the quality summary). |
| `auth_method` | text | yes | `password` or `publickey`. SSH only. |
| `extra` | text (JSON) | yes | Fields nothing depends on: SSH `pid`, `invalid_user`; firewall `protocol`, `bytes_sent`, `bytes_received`. |

### Required fields (a missing one flags the event)

- `authentication`: `timestamp_utc`, `username`, `src_ip`, `event_action`
- `network_connection`: `timestamp_utc`, `src_ip`, `dst_ip`, `event_action`

**Rules must skip any event with a missing required field.**

## 3. Source mappings

### Source A: SSH auth log (syslog text)

Example: `Nov 24 14:22:01 webserver sshd[4821]: Failed password for invalid user admin from 192.0.2.45 port 51234 ssh2`

| Log text | Maps to |
|---|---|
| `Nov 24 14:22:01` | `timestamp_utc`, using `LOGSIGHT_YEAR`. The day can be space-padded (`Nov  4`), so the loader must handle both. |
| `webserver` | `host` |
| `sshd[4821]`, or `sshd-session[4821]` in OpenSSH 9.8 and later | `extra.pid` |
| `Failed password` | `event_action=login_failed`, `auth_method=password` |
| `Accepted password` / `Accepted publickey` | `event_action=login_success`, `auth_method` from the text |
| `invalid user admin` | `username=admin`, `extra.invalid_user=true` |
| `for deploy` | `username=deploy` |
| `from 192.0.2.45 port 51234` | `src_ip`, `src_port` |

### Source B: firewall CSV

Header: `timestamp,src_ip,dst_ip,dst_port,protocol,action,bytes_sent,bytes_received`. Timestamps are ISO 8601 UTC.

| CSV column | Maps to |
|---|---|
| `timestamp` | `timestamp_utc` |
| `src_ip`, `dst_ip`, `dst_port` | same-named fields |
| `action` (`allowed` / `denied`) | `event_action` |
| `protocol`, `bytes_sent`, `bytes_received` | `extra` |

### Source C: FortiGate traffic log

One record per line, as `key=value` pairs. `load_firewall` recognises this format by itself, so the command line does not change. `source_type` is `firewall`, the same as Source B.

Example: `date=2026-11-24 time=16:20:30 eventtime=1795530030000000000 tz="+0200" logid="0000000013" type="traffic" srcip=192.0.2.45 srcport=51230 dstip=203.0.113.10 dstport=22 proto=6 action="deny" sentbyte=0 rcvdbyte=0`

| FortiGate key | Maps to |
|---|---|
| `eventtime` | `timestamp_utc` (it is already UTC). If it is missing: `date`, `time` and `tz` together. |
| `srcip`, `srcport`, `dstip`, `dstport` | `src_ip`, `src_port`, `dst_ip`, `dst_port` |
| `action` = `deny` | `event_action=denied` |
| `action` = `accept`, `start`, `close`, `timeout`, `client-rst`, `server-rst` | `event_action=allowed`: the policy let the session through |
| `action` = `dns`, `ip-conn` | No event, one issue. They report a failed lookup or connection, not a policy decision. |
| `proto`, `sentbyte`, `rcvdbyte`, `devname`, `policyid`, `action` | `extra` |

- Only `type="traffic"` lines become events. Other log types give one issue.
- `date` and `time` alone are the firewall's local time. Without `eventtime` or `tz` the time is stored as null and flagged.
- Written from Fortinet's log message reference. Tested on hand-written lines and on one real log from a FortiGate-VM 7.4.14 (`data/lab/README.md`).

## 4. Lines that cannot become events

A line whose `event_action` cannot be determined (an unrecognised syslog message, or a firewall `action` outside `allowed` / `denied`) produces **no event**. It produces one `ingest_issues` row instead. This is a documented loss, and the quality summary reports how many lines were skipped.

## 5. `ingest_issues` table (feeds the data-quality summary)

| Field | Meaning |
|---|---|
| `source_type`, `source_file`, `source_record_id` | Which line had the problem. Keyed this way because skipped lines have no `event_id`. |
| `field` | The field concerned (`timestamp_utc`, `src_ip`, `line`, ...). |
| `problem` | `missing`, `invalid`, or `unrecognised`. |

The quality summary reports: lines read, events created, lines skipped, issue counts by field and problem, and visibility limits (for example "firewall records have no host").

## 6. Alerts

`alerts` table: `alert_id`, `rule_id`, `severity` (`low` / `medium` / `high` / `critical`), `severity_score`, `detection_time`, `reason`.
`alert_events` table: `alert_id`, `event_id`. These are the matched events.

`detection_time` is the `timestamp_utc` of the event that completed the pattern (the `login_success`), **not** the wall-clock time the program ran. This keeps results reproducible.

`reason` is a plain-English sentence, for example: "5 failed password logins for 'deploy' from 192.0.2.45 within 5 minutes, followed by a successful login at 14:22:30Z. This is an indicator requiring analyst review, not proof of compromise."

## 7. Rules and parameters

| Rule | ID | Fires when | Defaults |
|---|---|---|---|
| Brute force then success | `R1` | A `login_success` is preceded by at least N `login_failed` events (password only) for the same `(username, src_ip)`, within a sliding window W ending at the success. | N=5, W=300 s |
| Denied then login | `R2` | A `login_success` from `src_ip` is preceded within W2 by at least D firewall `denied` events from the same `src_ip`. The denial must come first. Any destination port counts. | D=1, W2=600 s |
| Decision tree (benchmark) | `DT` | A `login_success` whose behaviour features (counts and timings of failures and denials in the hour before it; list in `logsight/tree_detector.py`) reach a leaf where at least half of the training logins were attacks. Trained on seeds 1 to 3 only. Never sees usernames, IPs or ports. | max depth 4 |

Edge-case decisions (tested in `tests/test_rules.py`):

- **Window edge:** an event exactly W seconds before the login counts. One second earlier does not. The same holds for W2.
- **Two logins after one brute force:** each successful login inside the window gets its own alert, even when both use the same failures. An analyst has to check each session.

Known limits (go in the paper): R1 misses a success from a different IP than the failures. R1 cannot tell a forgetful user from an attacker below the threshold. R2 produces false positives behind NAT or shared egress IPs.

## 8. Severity formula

Points are added, then banded.

| Component | Points |
|---|---|
| R1 base | 40 |
| R1, each failure beyond N | +5, capped at +20 |
| R2 base | 30 |
| R2, each denial beyond D | +5, capped at +15 |
| R1 and R2 both fire on the same `login_success` event | +20 on **each** of the two alerts (they stay separate alerts) |

Bands: **low** below 40, **medium** 40 to 59, **high** 60 to 79, **critical** 80 or above.
With the rules alone, critical needs R1 at full strength (+20) and R2 on the same login (+20): 40 + 20 + 20 = 80.

`DT` alerts score the percentage of attack logins in the tree leaf they reach (50 to 100), banded the same way.

## 9. Ground truth (kept apart from the data the SIEM reads)

File: `ground_truth.csv`, written by the generator into `data/generated/`. The detector never reads it. Only the evaluation harness loads it.

| Column | Meaning |
|---|---|
| `source_type`, `source_record_id` | Join key to `event_id`. |
| `scenario` | `benign_normal`, `benign_forgot_password`, `near_miss_no_success`, `near_miss_outside_window`, `near_miss_denied_outside_window`, `attack_brute_force`, `attack_denied_then_login`, and the hard cases below. |
| `attack_id` | Empty for benign and near-miss rows. One ID per injected attack sequence. |

Scoring is per attack (see `docs/experiment_log.md` when created). An attack is detected if at least one alert's matched events overlap it. An alert overlapping no attack is a false positive.

Seeds: tune on 1 to 3. Report final results only from held-out seeds 101 to 103.

**Hard cases.** Without these, every attack is obvious and every benign case is clearly benign, so any correct implementation scores 100% by construction. These cases are realistic situations the two rules are not designed to handle, so the evaluation measures real misses and false positives. Ten of each per dataset:

| Scenario | Label | What happens | Expected effect |
|---|---|---|---|
| `benign_many_typos` | benign | A real user fails 5-6 times in quick succession, then logs in | R1 fires: false positive |
| `benign_shared_ip` | benign | Office behind one NAT address: one machine is denied on port 23/445/3389, a colleague logs in from the same address 1-8 minutes later | R2 fires: false positive |
| `attack_slow_brute_force` | attack | 6-8 failures 45-90 s apart, then success | Fewer than 5 failures fall inside 300 s: R1 usually misses |
| `attack_distributed_brute_force` | attack | 3-4 addresses each guess 2-4 times at one account; the last one gets in | No (user, IP) pair reaches 5: R1 misses |

The mix of hard cases is our choice, so the headline precision and recall depend on it. Report the per-scenario breakdown alongside them.

## 10. Alert export (CSV)

Written by `logsight/export.py`, UTF-8, one row per (alert, matched event), with a header row.

| Columns | Meaning |
|---|---|
| `alert_id`, `rule_id`, `severity`, `severity_score`, `detection_time`, `reason` | The alert (section 6), repeated on each of its rows. |
| `event_id`, `timestamp_utc`, `event_action`, `username`, `src_ip`, `source_file`, `source_record_id`, `raw_record` | One matched event (section 2). |

- If a matched event is not in the event list, the row is kept and `raw_record` says `(record not found)`.
- Text starting with `=`, `+`, `-`, `@`, a tab or a carriage return gets a `'` in front, so a spreadsheet does not run it as a formula. An attacker chooses the username, so log text is not trusted. This changes the exported copy only, never the stored record.
