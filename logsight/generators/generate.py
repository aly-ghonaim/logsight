"""Synthetic log generator with ground-truth labels.

Writes three files into one folder:
    ssh_auth.log     syslog-style SSH auth lines   (what the SIEM reads)
    firewall.csv     firewall connection records   (what the SIEM reads)
    ground_truth.csv one label per event line      (ONLY the evaluation reads this)

Threat model: an attacker guesses passwords until one works (R1), or probes the
firewall, gets denied, and later logs in successfully (R2). Near-miss scenarios
look similar but should NOT alert, so false positives can be measured.

Hostile scenarios each get their own unique IP so one scenario can never
accidentally trigger a rule through another scenario's events. Same seed,
same files, byte for byte.
"""
import argparse
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

from logsight.config import LOGSIGHT_YEAR

SERVER_HOST = "webserver"
SERVER_IP = "203.0.113.10"
BENIGN_USERS = ["alice", "bob", "carol", "dave", "erin"]
TARGET_USERS = ["deploy", "admin", "backup", "svc_web"]
DAY_START = datetime(LOGSIGHT_YEAR, 11, 24)

# How many of each hostile scenario per dataset (each uses one of 254 unique IPs).
HOSTILE_COUNTS = {
    "near_miss_no_success": 20,
    "near_miss_outside_window": 20,
    "near_miss_denied_outside_window": 20,
    "attack_brute_force": 20,
    "attack_denied_then_login": 20,
}
FORGOT_COUNT = 100  # benign users who mistype their password 1-3 times

# Hard cases: realistic situations the rules are NOT expected to get right, so the
# evaluation measures real false positives and misses instead of a guaranteed 100%.
HARD_COUNTS = {
    "benign_many_typos": 10,               # R1 fires on an innocent user -> false positive
    "benign_shared_ip": 10,                # R2 fires on a shared office IP -> false positive
    "attack_slow_brute_force": 10,         # failures spread past 300 s -> R1 often misses
    "attack_distributed_brute_force": 10,  # guesses split across IPs -> R1 misses
}


class Builder:
    """Collects events from all scenarios, then writes sorted files."""

    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.events = []  # (when, source_type, text, scenario, attack_id)
        self.attack_counter = 0
        self.hostile_ips = [f"192.0.2.{n}" for n in range(1, 255)]
        self.rng.shuffle(self.hostile_ips)
        self.benign_ips = [f"198.51.100.{n}" for n in range(1, 255)]
        self.rng.shuffle(self.benign_ips)

    # ---- one line of each kind -------------------------------------------
    def ssh(self, when, ok, user, ip, scenario, attack_id="", method="password"):
        word = "Accepted" if ok else "Failed"
        pid = self.rng.randint(1000, 9999)
        port = self.rng.randint(40000, 65000)
        stamp = f"{when:%b} {when.day:>2} {when:%H:%M:%S}"  # syslog pads day with a space
        text = f"{stamp} {SERVER_HOST} sshd[{pid}]: {word} {method} for {user} from {ip} port {port} ssh2"
        self.events.append((when, "ssh_auth", text, scenario, attack_id))

    def firewall(self, when, ip, dst_port, action, scenario, attack_id=""):
        sent = self.rng.randint(0, 5000)
        received = self.rng.randint(0, 20000)
        text = f"{when:%Y-%m-%dT%H:%M:%SZ},{ip},{SERVER_IP},{dst_port},tcp,{action},{sent},{received}"
        self.events.append((when, "firewall", text, scenario, attack_id))

    # ---- helpers -----------------------------------------------------------
    def start_time(self):
        return DAY_START + timedelta(seconds=self.rng.randint(3600, 80000))

    def next_attack_id(self):
        self.attack_counter += 1
        return f"A{self.attack_counter:03d}"

    def failures(self, start, count, user, ip, scenario, attack_id, gap):
        """Add `count` failed logins spaced by random gaps; return the time after the last one."""
        when = start
        for _ in range(count):
            self.ssh(when, False, user, ip, scenario, attack_id)
            last = when
            when = when + timedelta(seconds=self.rng.randint(*gap))
        return last

    # ---- scenarios -----------------------------------------------------------
    def benign_normal(self):
        ip = self.rng.choice(self.benign_ips)
        t = self.start_time()
        self.firewall(t - timedelta(seconds=1), ip, 22, "allowed", "benign_normal")
        method = self.rng.choice(["password", "publickey"])
        self.ssh(t, True, self.rng.choice(BENIGN_USERS), ip, "benign_normal", method=method)
        self.firewall(t + timedelta(seconds=30), ip, 443, "allowed", "benign_normal")

    def benign_forgot_password(self):
        ip = self.benign_ips.pop()
        user = self.rng.choice(BENIGN_USERS)
        last = self.failures(self.start_time(), self.rng.randint(1, 3), user, ip,
                             "benign_forgot_password", "", (5, 20))
        self.ssh(last + timedelta(seconds=self.rng.randint(5, 20)), True, user, ip,
                 "benign_forgot_password")

    def near_miss_no_success(self):
        ip = self.hostile_ips.pop()
        self.failures(self.start_time(), self.rng.randint(5, 8), self.rng.choice(TARGET_USERS),
                      ip, "near_miss_no_success", "", (3, 10))

    def near_miss_outside_window(self):
        # Enough failures, but the success comes 400-900 s later: outside the 300 s window.
        ip = self.hostile_ips.pop()
        user = self.rng.choice(TARGET_USERS)
        last = self.failures(self.start_time(), self.rng.randint(5, 7), user, ip,
                             "near_miss_outside_window", "", (3, 10))
        self.ssh(last + timedelta(seconds=self.rng.randint(400, 900)), True, user, ip,
                 "near_miss_outside_window")

    def near_miss_denied_outside_window(self):
        # Denied, then a login 700-1500 s later: outside the 600 s window.
        ip = self.hostile_ips.pop()
        t = self.start_time()
        for i in range(self.rng.randint(1, 2)):
            self.firewall(t + timedelta(seconds=i * 2), ip, 22, "denied", "near_miss_denied_outside_window")
        later = t + timedelta(seconds=self.rng.randint(700, 1500))
        self.ssh(later, True, self.rng.choice(TARGET_USERS), ip, "near_miss_denied_outside_window")

    def attack_brute_force(self):
        ip = self.hostile_ips.pop()
        user = self.rng.choice(TARGET_USERS)
        attack = self.next_attack_id()
        last = self.failures(self.start_time(), self.rng.randint(6, 8), user, ip,
                             "attack_brute_force", attack, (2, 6))
        self.ssh(last + timedelta(seconds=self.rng.randint(3, 10)), True, user, ip,
                 "attack_brute_force", attack)

    def attack_denied_then_login(self):
        ip = self.hostile_ips.pop()
        attack = self.next_attack_id()
        t = self.start_time()
        for i in range(self.rng.randint(1, 3)):
            self.firewall(t + timedelta(seconds=i * 3), ip, 22, "denied", "attack_denied_then_login", attack)
        later = t + timedelta(seconds=self.rng.randint(70, 500))
        self.ssh(later, True, self.rng.choice(TARGET_USERS), ip, "attack_denied_then_login", attack)

    # ---- hard cases ------------------------------------------------------------
    def benign_many_typos(self):
        # A real user with caps lock on: 5-6 quick failures, then in. Looks exactly like R1.
        ip = self.benign_ips.pop()
        user = self.rng.choice(BENIGN_USERS)
        last = self.failures(self.start_time(), self.rng.randint(5, 6), user, ip,
                             "benign_many_typos", "", (5, 20))
        self.ssh(last + timedelta(seconds=self.rng.randint(5, 20)), True, user, ip,
                 "benign_many_typos")

    def benign_shared_ip(self):
        # Office behind one NAT address: one machine hits a blocked port, a colleague
        # then logs in normally from the same address. Looks exactly like R2.
        ip = self.benign_ips.pop()
        t = self.start_time()
        self.firewall(t, ip, self.rng.choice([23, 445, 3389]), "denied", "benign_shared_ip")
        later = t + timedelta(seconds=self.rng.randint(60, 500))
        self.ssh(later, True, self.rng.choice(BENIGN_USERS), ip, "benign_shared_ip")

    def attack_slow_brute_force(self):
        # A patient attacker guesses every 45-90 s to stay under rate limits, so only
        # some of the failures land inside R1's 300 s window.
        ip = self.hostile_ips.pop()
        user = self.rng.choice(TARGET_USERS)
        attack = self.next_attack_id()
        last = self.failures(self.start_time(), self.rng.randint(6, 8), user, ip,
                             "attack_slow_brute_force", attack, (45, 90))
        self.ssh(last + timedelta(seconds=self.rng.randint(45, 90)), True, user, ip,
                 "attack_slow_brute_force", attack)

    def attack_distributed_brute_force(self):
        # A botnet splits the guesses over 3-4 addresses (2-4 failures each), so no
        # single (user, IP) pair reaches R1's threshold of 5.
        user = self.rng.choice(TARGET_USERS)
        attack = self.next_attack_id()
        when = self.start_time()
        ips = [self.hostile_ips.pop() for _ in range(self.rng.randint(3, 4))]
        for ip in ips:
            when = self.failures(when, self.rng.randint(2, 4), user, ip,
                                 "attack_distributed_brute_force", attack, (2, 6))
            when = when + timedelta(seconds=self.rng.randint(2, 6))
        self.ssh(when, True, user, ips[-1], "attack_distributed_brute_force", attack)

    # ---- output ----------------------------------------------------------------
    def write(self, out_dir):
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        truth = []
        for source_type, filename, first_line in (("ssh_auth", "ssh_auth.log", 1),
                                                  ("firewall", "firewall.csv", 2)):
            # sorted() is stable, so equal timestamps keep creation order (deterministic).
            mine = sorted((e for e in self.events if e[1] == source_type), key=lambda e: e[0])
            lines = [e[2] for e in mine]
            if source_type == "firewall":
                header = "timestamp,src_ip,dst_ip,dst_port,protocol,action,bytes_sent,bytes_received"
                lines = [header] + lines
            (out_dir / filename).write_text("\n".join(lines) + "\n", encoding="utf-8")
            for offset, event in enumerate(mine):
                truth.append((source_type, first_line + offset, event[3], event[4]))
        with open(out_dir / "ground_truth.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f, lineterminator="\n")
            writer.writerow(["source_type", "source_record_id", "scenario", "attack_id"])
            writer.writerows(truth)
        return out_dir


def generate(seed, out_dir, benign_count=720, skip=()):
    """Build one dataset. Returns the folder holding the three files.

    skip names hostile or hard scenarios to leave out, for the decision tree's
    leave-one-scenario-out test (train without an attack type, test on it).
    """
    b = Builder(seed)
    for _ in range(benign_count):
        b.benign_normal()
    for _ in range(FORGOT_COUNT):
        b.benign_forgot_password()
    for name, count in HOSTILE_COUNTS.items():
        if name in skip:
            continue
        for _ in range(count):
            getattr(b, name)()
    for name, count in HARD_COUNTS.items():
        if name in skip:
            continue
        for _ in range(count):
            getattr(b, name)()
    return b.write(out_dir)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate a synthetic LogSight dataset.")
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--benign-count", type=int, default=720)
    args = parser.parse_args()
    print(generate(args.seed, args.out, args.benign_count))
