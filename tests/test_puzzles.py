import base64
import shutil
import statistics
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

import pytest

import build_captures
import check

ROOT = Path(__file__).resolve().parent.parent
TSHARK = shutil.which("tshark")
needs_tshark = pytest.mark.skipif(not TSHARK, reason="tshark isn't installed")


@pytest.fixture(scope="session")
def captures(tmp_path_factory):
    out = tmp_path_factory.mktemp("captures")
    build_captures.build_all(out)
    return {folder[:2]: out / folder / "capture.pcap" for folder, *_ in build_captures.PUZZLES}


def fields(capture, display_filter, *names):
    """Run tshark with a display filter and return the requested fields."""
    cmd = [TSHARK, "-r", str(capture), "-Y", display_filter, "-T", "fields", "-E", "occurrence=f"]
    for name in names:
        cmd += ["-e", name]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return [line.split("\t") for line in out.splitlines() if line.strip()]


# ---------------------------------------------------------------- build and check

def test_build_is_reproducible(tmp_path):
    first = build_captures.build_all(tmp_path / "a")
    second = build_captures.build_all(tmp_path / "b")
    for (a, _), (b, _) in zip(first, second):
        assert a.read_bytes() == b.read_bytes(), a.parent.name


def test_checker_accepts_every_answer():
    assert set(check.ANSWERS) == set(build_captures.ANSWERS)
    for number, answer in build_captures.ANSWERS.items():
        assert check.main([number, answer]) == 0


def test_checker_is_forgiving_about_format(capsys):
    assert check.main(["2", " 22, 80 ,3389 "]) == 0
    assert check.main(["01", "spring2026!"]) == 0
    assert check.main(["01", "Spring2026"]) == 1
    assert "Not quite" in capsys.readouterr().out


def test_checker_rejects_unknown_puzzles(capsys):
    assert check.main(["99", "anything"]) == 2
    assert check.main([]) == 2


def test_every_puzzle_has_a_readme():
    for folder, *_ in build_captures.PUZZLES:
        readme = ROOT / "puzzles" / folder / "README.md"
        if not readme.exists():
            pytest.skip("puzzle READMEs not written yet")
        assert f"python check.py {folder[:2]}" in readme.read_text()


# ---------------------------------------------------------------- solve them with tshark

@needs_tshark
def test_01_the_password_that_worked(captures):
    rows = fields(captures["01"], "ftp", "tcp.stream", "ftp.request.command",
                  "ftp.request.arg", "ftp.response.code")
    logged_in = {stream for stream, _, _, code in rows if code == "230"}
    passwords = [arg for stream, cmd, arg, _ in rows if cmd == "PASS" and stream in logged_in]
    assert passwords == [build_captures.ANSWERS["01"]]
    tried = [arg for _, cmd, arg, _ in rows if cmd == "PASS"]
    assert len(tried) == 3  # two failures first, so the first PASS isn't the answer


@needs_tshark
def test_02_open_ports(captures):
    rows = fields(captures["02"], "ip.src == 10.20.0.15 && tcp.flags.syn == 1 && tcp.flags.ack == 1",
                  "tcp.srcport")
    ports = sorted({int(port) for (port,) in rows})
    assert ",".join(map(str, ports)) == build_captures.ANSWERS["02"]


@needs_tshark
def test_03_two_gateways(captures):
    assert fields(captures["03"], "arp.duplicate-address-detected", "frame.number")
    claims = fields(captures["03"], "arp.opcode == 2 && arp.src.proto_ipv4 == 192.168.10.1",
                    "arp.src.hw_mac")
    first, *rest = [mac for (mac,) in claims]
    impostor = {mac for mac in rest if mac != first}
    assert len(impostor) == 1
    own = fields(captures["03"], f"arp.opcode == 1 && arp.src.hw_mac == {impostor.pop()}",
                 "arp.src.proto_ipv4")
    assert {ip for (ip,) in own} == {build_captures.ANSWERS["03"]}


@needs_tshark
def test_04_dns_lookups(captures):
    names = [name for (name,) in fields(captures["04"], "dns.flags.response == 0", "dns.qry.name")]
    busiest, _ = Counter(".".join(n.split(".")[-2:]) for n in names).most_common(1)[0]
    chunks = sorted((n.split(".")[1], n.split(".")[0]) for n in names if n.endswith(busiest))
    encoded = "".join(chunk for _, chunk in chunks).upper()
    data = base64.b32decode(encoded + "=" * (-len(encoded) % 8))
    first_line = data.split(b"\n")[0].decode()
    assert first_line == "FILE " + build_captures.ANSWERS["04"]


@needs_tshark
def test_05_check_ins(captures):
    times = defaultdict(list)
    for t, dst in fields(captures["05"], "http.request && ip.src == 10.20.0.23",
                         "frame.time_epoch", "ip.dst"):
        times[dst].append(float(t))

    def spread(ts):
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        return statistics.pstdev(gaps) / statistics.mean(gaps)

    regular = min((dst for dst in times if len(times[dst]) >= 5), key=lambda d: spread(times[d]))
    assert regular == build_captures.ANSWERS["05"]
    # Counting requests alone shouldn't give it away.
    assert max(times, key=lambda d: len(times[d])) != regular


@needs_tshark
def test_06_big_upload(captures):
    sent = Counter()
    for stream, length in fields(captures["06"], "ip.src == 10.20.0.57 && tcp.len > 0",
                                 "tcp.stream", "tcp.len"):
        sent[stream] += int(length)
    names = dict(fields(captures["06"], "tls.handshake.type == 1", "tcp.stream",
                        "tls.handshake.extensions_server_name"))
    biggest = max(sent, key=sent.get)
    assert names[biggest] == build_captures.ANSWERS["06"]
