# FortiGate lab capture (Thu 31 Dec 2026)

Real logs from a FortiGate-VM 7.4.14 (evaluation licence) in an isolated VMware lab. Only RFC 5737 addresses;
no internet during the capture.

| Machine | Network | Address |
|---|---|---|
| Windows host (attacker) | VMware host-only, FortiGate port1 | 198.51.100.1 |
| FortiGate-VM | port1 / port3 | 198.51.100.99 / 192.0.2.1 |
| Kali (SSH server) | LAN segment, FortiGate port3 | 192.0.2.10 |

Firewall policy `lab-ssh-allow`: port1 to port3, SSH only, NAT off, all sessions logged. Everything else hits the
implicit deny, which is logged (`fwpolicy-implicit-log enable`).

- `fortigate_lab.log`: Log & Report > Forward Traffic, downloaded raw (times in the FortiGate's zone, `tz="-0800"`).
- `ssh_lab.log`: `TZ=UTC journalctl -u ssh --since today -o short` on Kali.

## Answer key (UTC)

| Time | What was done | Expected |
|---|---|---|
| 15:12:07 | One clean SSH login | No alert |
| 15:14-15:15 | 6 wrong passwords (two connections of 3) | Part of attack 1 |
| 15:16:01 | Correct password | R1 |
| 15:27 | `Test-NetConnection 192.0.2.10 -Port 23` (blocked) | Firewall denies |
| 15:28:49 | Correct password | R2 |

## Result

`python -m logsight.cli run --ssh data/lab/ssh_lab.log --firewall data/lab/fortigate_lab.log --db lab.db`

| Rule | Time (UTC) | Score | Matches the key? |
|---|---|---|---|
| R1 | 15:16:01 | 45, medium (6 failures) | Yes |
| R2 | 15:28:49 | 45, medium (18 denials in the 10 minutes before) | Yes |

No alert on the 15:12:07 clean login. 2 of 2 attacks detected, 0 false alerts. 44 lines read, 31 events, 13 lines
skipped (PAM and service messages the SSH loader does not use).

Notes:
- `Test-NetConnection` sends a ping and Windows name lookups (UDP 137) as well as the port 23 attempts, so the
  firewall logged 18 denials, not one.
- Kali 2025 logs SSH as `sshd-session[pid]`; the loader was changed to accept it (PR #22).
- This is one small capture, not a benchmark: it shows the loaders and rules work on real FortiGate and OpenSSH logs.
