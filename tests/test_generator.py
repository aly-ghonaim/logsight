"""Tests for the synthetic data generator and its ground-truth labels."""
import csv
import ipaddress

from logsight.generators.generate import generate

DOC_RANGES = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def read_lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def read_truth(folder):
    with open(folder / "ground_truth.csv", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_same_seed_gives_identical_files(tmp_path):
    a = generate(seed=1, out_dir=tmp_path / "a")
    b = generate(seed=1, out_dir=tmp_path / "b")
    for name in ("ssh_auth.log", "firewall.csv", "ground_truth.csv"):
        assert (a / name).read_bytes() == (b / name).read_bytes()


def test_different_seeds_give_different_files(tmp_path):
    a = generate(seed=1, out_dir=tmp_path / "a")
    b = generate(seed=2, out_dir=tmp_path / "b")
    assert (a / "ssh_auth.log").read_bytes() != (b / "ssh_auth.log").read_bytes()


def test_every_event_line_has_exactly_one_label(tmp_path):
    folder = generate(seed=1, out_dir=tmp_path)
    ssh_count = len(read_lines(folder / "ssh_auth.log"))
    fw_count = len(read_lines(folder / "firewall.csv")) - 1  # minus header
    truth = read_truth(folder)
    assert len([r for r in truth if r["source_type"] == "ssh_auth"]) == ssh_count
    assert len([r for r in truth if r["source_type"] == "firewall"]) == fw_count


def test_labels_point_at_the_right_lines(tmp_path):
    folder = generate(seed=1, out_dir=tmp_path)
    ssh = read_lines(folder / "ssh_auth.log")
    fw = read_lines(folder / "firewall.csv")
    for row in read_truth(folder):
        number = int(row["source_record_id"])
        if row["source_type"] == "ssh_auth":
            assert "sshd[" in ssh[number - 1]
        else:
            assert number >= 2  # line 1 is the CSV header
            assert fw[number - 1].count(",") == 7


def test_only_documentation_ip_addresses_appear(tmp_path):
    folder = generate(seed=1, out_dir=tmp_path)
    for line in read_lines(folder / "firewall.csv")[1:]:
        fields = line.split(",")
        for value in (fields[1], fields[2]):
            assert any(ipaddress.ip_address(value) in net for net in DOC_RANGES)
    for line in read_lines(folder / "ssh_auth.log"):
        ip = line.split(" from ")[1].split(" ")[0]
        assert any(ipaddress.ip_address(ip) in net for net in DOC_RANGES)


def test_attack_labels_are_consistent(tmp_path):
    truth = read_truth(generate(seed=1, out_dir=tmp_path))
    for row in truth:
        is_attack_scenario = row["scenario"].startswith("attack_")
        assert is_attack_scenario == (row["attack_id"] != "")
    scenarios = {r["scenario"] for r in truth}
    assert {"attack_brute_force", "attack_denied_then_login"} <= scenarios
    assert "near_miss_outside_window" in scenarios


def test_brute_force_attack_ends_with_a_success(tmp_path):
    folder = generate(seed=1, out_dir=tmp_path)
    ssh = read_lines(folder / "ssh_auth.log")
    by_attack = {}
    for row in read_truth(folder):
        if row["scenario"] == "attack_brute_force":
            by_attack.setdefault(row["attack_id"], []).append(int(row["source_record_id"]))
    assert by_attack
    for numbers in by_attack.values():
        last_line = ssh[max(numbers) - 1]
        assert "Accepted password" in last_line
        assert all("Failed password" in ssh[n - 1] for n in numbers if n != max(numbers))
