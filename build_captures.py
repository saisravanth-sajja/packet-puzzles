#!/usr/bin/env python3
"""Builds capture.pcap for every puzzle.

Spoiler warning: this file contains the answers. Solve the puzzles first.

All of the traffic is made up. Addresses come from private and documentation
ranges, domains end in .example, and the random parts are seeded, so every
run writes byte-identical files.
"""

import argparse
import base64
import random
import struct
from datetime import datetime, timezone
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

PUZZLE_DIR = Path(__file__).resolve().parent / "puzzles"
MSS = 1460
BROADCAST = "ff:ff:ff:ff:ff:ff"
CORP_GATEWAY_MAC = "00:1e:bd:4a:22:01"

ANSWERS = {
    "01": "Spring2026!",
    "02": "22,80,3389",
    "03": "192.168.10.66",
    "04": "payroll_2026-11.csv",
    "05": "203.0.113.80",
    "06": "files.dropzone-share.example",
}


class Host:
    def __init__(self, ip, mac, ttl, ip_id):
        self.ip, self.mac, self.ttl, self.ip_id = ip, mac, ttl, ip_id


class Capture:
    """A list of packets plus a clock, so each capture reads like a timeline."""

    def __init__(self, seed, start):
        self.rnd = random.Random(seed)
        self.t = datetime.fromisoformat(start).replace(tzinfo=timezone.utc).timestamp()
        self.packets = []

    def host(self, ip, mac, ttl=64):
        # Hosts on the far side of the router show up with the router's MAC.
        return Host(ip, mac, ttl, self.rnd.randrange(65536))

    def wait(self, seconds):
        self.t += seconds

    def add(self, pkt, gap=0.0002):
        self.t += gap
        pkt.time = round(self.t, 6)
        self.packets.append(pkt)

    def ip(self, src, dst, ttl=None):
        src.ip_id = (src.ip_id + 1) % 65536
        return IP(src=src.ip, dst=dst.ip, ttl=ttl or src.ttl, id=src.ip_id, flags="DF")

    def dns(self, client, server, name, answers=(), rtt=0.004):
        sport = self.rnd.randint(49152, 65535)
        qid = self.rnd.getrandbits(16)
        question = DNSQR(qname=name, qtype="A")
        self.add(Ether(src=client.mac, dst=server.mac) / self.ip(client, server)
                 / UDP(sport=sport, dport=53) / DNS(id=qid, rd=1, qd=question))
        records = [DNSRR(rrname=name, type="A", ttl=300, rdata=a) for a in answers]
        reply = DNS(id=qid, qr=1, rd=1, ra=1, rcode=0 if answers else 3, qd=question, an=records)
        self.add(Ether(src=server.mac, dst=client.mac) / self.ip(server, client)
                 / UDP(sport=53, dport=sport) / reply, gap=rtt)

    def save(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        wrpcap(str(path), self.packets)


class Tcp:
    """One TCP connection with the sequence numbers kept straight.

    With via set, every segment shows up twice: once going to the host in
    the middle, and once as that host forwards it on (TTL one lower).
    """

    def __init__(self, cap, client, server, dport, rtt=0.0005, via=None):
        self.cap, self.client, self.server = cap, client, server
        self.dport, self.rtt, self.via = dport, rtt, via
        self.sport = cap.rnd.randint(49152, 65535)
        self.seq = {id(client): cap.rnd.getrandbits(32), id(server): cap.rnd.getrandbits(32)}

    def _send(self, src, flags, payload=b"", gap=0.0002, options=None):
        dst = self.server if src is self.client else self.client
        ports = (self.sport, self.dport) if src is self.client else (self.dport, self.sport)
        tcp = TCP(sport=ports[0], dport=ports[1], flags=flags, seq=self.seq[id(src)],
                  ack=self.seq[id(dst)] if "A" in flags else 0,
                  window=64240 if "S" in flags else 1026, options=options or [])
        segment = self.cap.ip(src, dst) / tcp
        if payload:
            segment = segment / Raw(payload)
        if self.via is None:
            self.cap.add(Ether(src=src.mac, dst=dst.mac) / segment, gap)
        else:
            self.cap.add(Ether(src=src.mac, dst=self.via.mac) / segment, gap)
            forwarded = segment.copy()
            forwarded[IP].ttl -= 1
            self.cap.add(Ether(src=self.via.mac, dst=dst.mac) / forwarded, 0.00008)
        self.seq[id(src)] = (self.seq[id(src)] + len(payload) + ("S" in flags) + ("F" in flags)) % 2**32

    def open(self):
        self._send(self.client, "S", options=[("MSS", MSS), ("NOP", None), ("WScale", 8),
                                              ("NOP", None), ("NOP", None), ("SAckOK", b"")])
        self._send(self.server, "SA", gap=self.rtt, options=[("MSS", MSS), ("NOP", None),
                                                             ("NOP", None), ("SAckOK", b""),
                                                             ("NOP", None), ("WScale", 7)])
        self._send(self.client, "A")
        return self

    def say(self, src, data, gap=0.0003):
        """Send data from src. Bytes get cut into full-size segments; a list
        goes out one item per segment. The other side ACKs every second one."""
        dst = self.server if src is self.client else self.client
        if isinstance(data, bytes):
            data = [data[i:i + MSS] for i in range(0, len(data), MSS)]
        for i, segment in enumerate(data):
            last = i == len(data) - 1
            self._send(src, "PA" if last else "A", segment, gap=gap if i == 0 else 0.00012)
            if last or i % 2 == 1:
                self._send(dst, "A", gap=0.00005 if dst is self.client else self.rtt)

    def close(self, by=None):
        by = by or self.client
        other = self.server if by is self.client else self.client
        self._send(by, "FA")
        self._send(other, "FA", gap=self.rtt)
        self._send(by, "A")


def http_get(cap, client, server, host, path, body, status="200 OK", rtt=0.02,
             content_type="text/html", agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"):
    c = Tcp(cap, client, server, 80, rtt=rtt).open()
    c.say(client, (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n").encode())
    c.say(server, (f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n"
                   f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body,
          gap=rtt)
    c.close(by=server)


# ---------------------------------------------------------------- TLS

def tls_record(content_type, body):
    return bytes([content_type]) + struct.pack("!HH", 0x0303, len(body)) + body


def tls_ext(ext_type, body):
    return struct.pack("!HH", ext_type, len(body)) + body


def client_hello(rnd, server_name, session_id):
    name = server_name.encode()
    suites = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030]
    sigalgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    alpn = b"\x02h2\x08http/1.1"
    extensions = (
        tls_ext(0x0000, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
        + tls_ext(0x000A, struct.pack("!HHHH", 6, 0x001D, 0x0017, 0x0018))
        + tls_ext(0x000B, b"\x01\x00")
        + tls_ext(0x000D, struct.pack("!H", 2 * len(sigalgs)) + b"".join(struct.pack("!H", s) for s in sigalgs))
        + tls_ext(0x0010, struct.pack("!H", len(alpn)) + alpn)
        + tls_ext(0x002B, b"\x04" + struct.pack("!HH", 0x0304, 0x0303))
        + tls_ext(0x002D, b"\x01\x01")
        + tls_ext(0x0033, struct.pack("!HHH", 36, 0x001D, 32) + rnd.randbytes(32))
    )
    body = (struct.pack("!H", 0x0303) + rnd.randbytes(32) + bytes([32]) + session_id
            + struct.pack("!H", 2 * len(suites)) + b"".join(struct.pack("!H", s) for s in suites)
            + b"\x01\x00" + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return bytes([0x16]) + struct.pack("!HH", 0x0301, len(handshake)) + handshake


def server_hello(rnd, session_id):
    extensions = (tls_ext(0x002B, struct.pack("!H", 0x0304))
                  + tls_ext(0x0033, struct.pack("!HH", 0x001D, 32) + rnd.randbytes(32)))
    body = (struct.pack("!H", 0x0303) + rnd.randbytes(32) + bytes([32]) + session_id
            + struct.pack("!HB", 0x1301, 0) + struct.pack("!H", len(extensions)) + extensions)
    return tls_record(0x16, b"\x02" + len(body).to_bytes(3, "big") + body)


def encrypted(rnd, size):
    """Application data records that each fill one segment."""
    records = []
    while size > 0:
        n = min(size, MSS - 5)
        records.append(tls_record(0x17, rnd.randbytes(n)))
        size -= n
    return records


def tls_session(cap, client, server, name, upload, download, rtt):
    c = Tcp(cap, client, server, 443, rtt=rtt).open()
    session_id = cap.rnd.randbytes(32)
    c.say(client, [client_hello(cap.rnd, name, session_id)])
    # Everything after the ServerHello is encrypted in TLS 1.3.
    c.say(server, [server_hello(cap.rnd, session_id) + tls_record(0x14, b"\x01")
                   + tls_record(0x17, cap.rnd.randbytes(1180))] + encrypted(cap.rnd, 2900), gap=rtt)
    c.say(client, [tls_record(0x14, b"\x01") + tls_record(0x17, cap.rnd.randbytes(53))])
    c.say(client, encrypted(cap.rnd, upload))
    c.say(server, encrypted(cap.rnd, download), gap=rtt)
    c.close()


# ---------------------------------------------------------------- puzzles

def ftp_login(cap):
    pc = cap.host("10.20.0.31", "18:66:da:5e:33:01", ttl=128)
    files = cap.host("10.20.0.5", "00:50:56:8a:00:05")
    resolver = cap.host("10.20.0.2", "00:50:56:8a:00:02", ttl=128)

    def session(password, works):
        c = Tcp(cap, pc, files, 21).open()
        c.say(files, b"220 (vsFTPd 3.0.5)\r\n", gap=0.003)
        cap.wait(1.6 + cap.rnd.random())
        c.say(pc, b"USER backup\r\n")
        c.say(files, b"331 Please specify the password.\r\n", gap=0.0006)
        cap.wait(2.0 + 2 * cap.rnd.random())
        c.say(pc, b"PASS " + password.encode() + b"\r\n")
        if not works:
            c.say(files, b"530 Login incorrect.\r\n", gap=1.0)  # vsftpd waits before saying no
            cap.wait(0.4)
            c.say(pc, b"QUIT\r\n")
            c.say(files, b"221 Goodbye.\r\n", gap=0.0005)
            c.close(by=files)
            return
        c.say(files, b"230 Login successful.\r\n", gap=0.0009)
        for command, reply in [(b"SYST", b"215 UNIX Type: L8"),
                               (b"PWD", b'257 "/home/backup" is the current directory'),
                               (b"TYPE I", b"200 Switching to Binary mode.")]:
            cap.wait(0.05)
            c.say(pc, command + b"\r\n")
            c.say(files, reply + b"\r\n", gap=0.0004)
        cap.wait(6.2)
        c.say(pc, b"QUIT\r\n")
        c.say(files, b"221 Goodbye.\r\n", gap=0.0004)
        c.close(by=files)

    cap.dns(pc, resolver, "files01.corp.example", ["10.20.0.5"])
    session("Autumn2025!", works=False)
    cap.wait(14.7)
    session("Spring2026", works=False)
    cap.wait(9.3)
    session(ANSWERS["01"], works=True)


def open_ports(cap):
    user = cap.host("10.20.0.31", "18:66:da:5e:33:01", ttl=128)
    server = cap.host("10.20.0.15", "00:50:56:8a:00:15", ttl=128)
    scanner = cap.host("10.20.0.66", "08:00:27:e0:42:66")

    page = b"<html><body><h1>app15</h1><p>All services running.</p></body></html>\r\n"
    http_get(cap, user, server, "app15.corp.example", "/", page, rtt=0.0006)
    cap.wait(41.0)

    is_open = {int(p) for p in ANSWERS["02"].split(",")}
    silent = {135, 139, 445}  # the firewall drops these, so no reply at all
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
             993, 995, 1433, 1723, 3306, 3389, 5900, 8080, 8443]
    cap.rnd.shuffle(ports)
    sport = 61834

    def syn(port):
        seq = cap.rnd.getrandbits(32)
        cap.add(Ether(src=scanner.mac, dst=server.mac) / cap.ip(scanner, server)
                / TCP(sport=sport, dport=port, flags="S", seq=seq, window=1024,
                      options=[("MSS", 1460)]), gap=0.0002)
        return seq

    for port in ports:
        seq = syn(port)
        if port in is_open:
            cap.add(Ether(src=server.mac, dst=scanner.mac) / cap.ip(server, scanner)
                    / TCP(sport=port, dport=sport, flags="SA", seq=cap.rnd.getrandbits(32),
                          ack=seq + 1, window=65535, options=[("MSS", 1460)]), gap=0.0003)
            cap.add(Ether(src=scanner.mac, dst=server.mac) / cap.ip(scanner, server)
                    / TCP(sport=sport, dport=port, flags="R", seq=seq + 1, window=0), gap=0.00005)
        elif port not in silent:
            cap.add(Ether(src=server.mac, dst=scanner.mac) / cap.ip(server, scanner)
                    / TCP(sport=port, dport=sport, flags="RA", seq=0, ack=seq + 1, window=0),
                    gap=0.0003)
    # The scanner tries the silent ports once more before giving up on them.
    cap.wait(1.0)
    for port in sorted(silent):
        syn(port)


def two_gateways(cap):
    gateway = cap.host("192.168.10.1", "24:5a:4c:a8:0a:01")
    pc = cap.host("192.168.10.23", "8c:ec:4b:91:0a:17", ttl=128)
    printer = cap.host("192.168.10.40", "3c:d9:2b:a0:77:40")
    impostor = cap.host(ANSWERS["03"], "dc:a6:32:5b:e8:42")
    site = cap.host("192.0.2.80", gateway.mac, ttl=54)

    def who_has(asker, ip):
        cap.add(Ether(src=asker.mac, dst=BROADCAST)
                / ARP(op=1, hwsrc=asker.mac, psrc=asker.ip, hwdst="00:00:00:00:00:00", pdst=ip),
                gap=0.3)

    def is_at(mac, ip, to):
        cap.add(Ether(src=mac, dst=to.mac) / ARP(op=2, hwsrc=mac, psrc=ip, hwdst=to.mac, pdst=to.ip),
                gap=0.0004)

    who_has(pc, gateway.ip)
    is_at(gateway.mac, gateway.ip, pc)
    cap.dns(pc, gateway, "www.example.com", [site.ip], rtt=0.018)
    page = b"<html><body><p>Example Domain</p></body></html>\r\n"
    http_get(cap, pc, site, "www.example.com", "/", page, rtt=0.024)
    cap.wait(3.1)
    who_has(pc, printer.ip)
    is_at(printer.mac, printer.ip, pc)

    # A new device joins and looks up the gateway and the PC.
    cap.wait(22.4)
    who_has(impostor, gateway.ip)
    is_at(gateway.mac, gateway.ip, impostor)
    who_has(impostor, pc.ip)
    is_at(pc.mac, pc.ip, impostor)
    cap.wait(1.5)

    # Then it starts telling each side that it is the other one.
    for round_ in range(12):
        is_at(impostor.mac, gateway.ip, pc)
        is_at(impostor.mac, pc.ip, gateway)
        cap.wait(2.0)
        if round_ == 4:
            # The PC's traffic now goes through the impostor.
            login = (b"POST /login HTTP/1.1\r\nHost: www.example.com\r\n"
                     b"Content-Type: application/x-www-form-urlencoded\r\n"
                     b"Content-Length: 33\r\n\r\nuser=dlee&password=Harbor-Light-7")
            c = Tcp(cap, pc, site, 80, rtt=0.026, via=impostor).open()
            c.say(pc, login)
            c.say(site, b"HTTP/1.1 302 Found\r\nLocation: /home\r\nContent-Length: 0\r\n\r\n", gap=0.026)
            c.close(by=site)
        if round_ == 8:
            # The real gateway still answers when asked, so both show up.
            who_has(pc, gateway.ip)
            is_at(gateway.mac, gateway.ip, pc)


def dns_lookups(cap):
    pc = cap.host("10.20.0.44", "f8:bc:12:6b:2c:44", ttl=128)
    resolver = cap.host("10.20.0.2", "00:50:56:8a:00:02", ttl=128)
    everyday = [
        ("intranet.corp.example", ["10.20.0.8"]),
        ("www.example.com", ["192.0.2.80"]),
        ("time.example.net", ["198.51.100.123"]),
        ("cdn.example.net", ["198.51.100.40", "198.51.100.41"]),
        ("wpad.corp.example", []),
        ("mail.corp.example", ["10.20.0.12"]),
        ("teams.corp.example", ["10.20.0.14"]),
        ("updates.example.org", ["203.0.113.9"]),
    ]
    rows = [
        "employee_id,name,department,monthly_salary",
        "1042,A. Ortiz,Finance,7150", "1043,B. Chen,Finance,6900",
        "1057,C. Novak,Engineering,8800", "1061,D. Okafor,Sales,6400",
        "1064,E. Laine,Engineering,9100", "1070,F. Haddad,Support,5200",
        "1073,G. Moreau,Sales,6650", "1081,H. Sato,Engineering,8450",
    ]
    data = f"FILE {ANSWERS['04']}\n".encode() + "\n".join(rows).encode() + b"\n"
    encoded = base64.b32encode(data).decode().rstrip("=").lower()
    chunks = [encoded[i:i + 52] for i in range(0, len(encoded), 52)]

    for name, answers in everyday[:5]:
        cap.dns(pc, resolver, name, answers)
        cap.wait(cap.rnd.uniform(0.5, 7.0))
    for n, chunk in enumerate(chunks):
        cap.dns(pc, resolver, f"{chunk}.{n:02d}.x.cdnmetrics.example", ["192.0.2.1"], rtt=0.035)
        cap.wait(cap.rnd.uniform(0.2, 0.9))
        if n % 5 == 4:
            name, answers = cap.rnd.choice(everyday)
            cap.dns(pc, resolver, name, answers)
    for name, answers in everyday[5:]:
        cap.wait(cap.rnd.uniform(2.0, 9.0))
        cap.dns(pc, resolver, name, answers)


def check_ins(cap):
    pc = cap.host("10.20.0.23", "b0:7b:25:3f:90:23", ttl=128)
    resolver = cap.host("10.20.0.2", "00:50:56:8a:00:02", ttl=128)
    beacon = cap.host(ANSWERS["05"], CORP_GATEWAY_MAC, ttl=51)
    news = cap.host("198.51.100.24", CORP_GATEWAY_MAC, ttl=55)
    updates = cap.host("198.51.100.10", CORP_GATEWAY_MAC, ttl=57)
    static = cap.host("192.0.2.44", CORP_GATEWAY_MAC, ttl=56)

    events = []
    t = 12.0
    while t < 1800:
        events.append((t, "beacon"))
        t += 60 + cap.rnd.uniform(-2.5, 2.5)
    for start in (95, 344, 610, 902, 1260, 1555):  # someone reading the news
        t = start + cap.rnd.uniform(0, 20)
        for _ in range(cap.rnd.randint(4, 7)):
            events.append((t, "news"))
            t += cap.rnd.uniform(1.5, 25.0)
    for t in (230, 1130):
        events.append((t + cap.rnd.uniform(0, 30), "updates"))
    events.append((470 + cap.rnd.uniform(0, 30), "static"))
    events.sort()

    start, looked_up = cap.t, set()
    for offset, kind in events:
        cap.t = max(cap.t, start + offset)
        if kind == "beacon":
            if "beacon" not in looked_up:
                cap.dns(pc, resolver, "status.cloudmetrics.example", [beacon.ip])
            http_get(cap, pc, beacon, "status.cloudmetrics.example", "/api/v2/status?id=4f2a9c",
                     b'{"task":"none"}', rtt=0.071, content_type="application/json",
                     agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
        elif kind == "news":
            if "news" not in looked_up:
                cap.dns(pc, resolver, "www.daily-news.example", [news.ip])
            article = cap.rnd.randint(18000, 18990)
            body = b"<html><body>" + bytes(cap.rnd.choice(b"abcdefghij ") for _ in range(cap.rnd.randint(1500, 9000))) + b"</body></html>"
            http_get(cap, pc, news, "www.daily-news.example", f"/story/{article}", body, rtt=0.033)
        elif kind == "updates":
            if "updates" not in looked_up:
                cap.dns(pc, resolver, "update.os-vendor.example", [updates.ip])
            http_get(cap, pc, updates, "update.os-vendor.example", "/v1/check?os=win11", b"",
                     status="204 No Content", rtt=0.041)
        else:
            cap.dns(pc, resolver, "static.example.net", [static.ip])
            script = b"function init(){" + bytes(cap.rnd.choice(b"abcdefxyz=;.()") for _ in range(2400)) + b"}"
            http_get(cap, pc, static, "static.example.net", "/js/app.3f9a.min.js", script,
                     rtt=0.029, content_type="application/javascript")
        looked_up.add(kind)


def big_upload(cap):
    pc = cap.host("10.20.0.57", "a4:bb:6d:71:0e:57", ttl=128)
    resolver = cap.host("10.20.0.2", "00:50:56:8a:00:02", ttl=128)
    visits = [
        ("mail.corp-suite.example", "198.51.100.31", 4_100, 38_000, 0.031),
        ("cdn.static-assets.example", "192.0.2.61", 1_600, 94_000, 0.012),
        ("api.weather-widget.example", "198.51.100.77", 900, 2_400, 0.048),
        ("telemetry.os-vendor.example", "192.0.2.19", 9_200, 700, 0.037),
        (ANSWERS["06"], "203.0.113.140", 262_000, 3_100, 0.064),
        ("cdn.static-assets.example", "192.0.2.61", 1_100, 41_000, 0.012),
        ("mail.corp-suite.example", "198.51.100.31", 2_300, 12_500, 0.031),
    ]
    seen = set()
    for name, ip, upload, download, rtt in visits:
        if name not in seen:
            cap.dns(pc, resolver, name, [ip])
            seen.add(name)
        server = cap.host(ip, CORP_GATEWAY_MAC, ttl=52 + cap.rnd.randint(0, 6))
        tls_session(cap, pc, server, name, upload, download, rtt)
        cap.wait(cap.rnd.uniform(4.0, 40.0))


PUZZLES = [
    ("01-ftp-login", 101, "2026-11-12T09:14:05", ftp_login),
    ("02-open-ports", 202, "2026-11-12T22:41:17", open_ports),
    ("03-two-gateways", 303, "2026-11-13T13:02:40", two_gateways),
    ("04-dns-lookups", 404, "2026-11-14T16:27:09", dns_lookups),
    ("05-check-ins", 505, "2026-11-16T08:55:00", check_ins),
    ("06-big-upload", 606, "2026-11-17T18:12:33", big_upload),
]


def build_all(out_dir=PUZZLE_DIR):
    written = []
    for folder, seed, start, make in PUZZLES:
        cap = Capture(seed, start)
        make(cap)
        path = Path(out_dir) / folder / "capture.pcap"
        cap.save(path)
        written.append((path, len(cap.packets)))
    return written


def main(argv=None):
    p = argparse.ArgumentParser(description="Build capture.pcap for every puzzle.")
    p.add_argument("--out", default=str(PUZZLE_DIR), help="folder to write into (default: puzzles/)")
    args = p.parse_args(argv)
    for path, count in build_all(args.out):
        print(f"{path.parent.name}: {count} packets, {path.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
