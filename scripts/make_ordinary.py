"""Writes a capture of ordinary DNS traffic of an invented office, hard cases included.

    python3 scripts/make_ordinary.py OUT.pcap [--clients 40] [--seed 1]

The hard cases are what other tunnel detectors trip over: mail servers asking block
lists, random host names of delivery networks, cloud names with long ids, devices that
ask the same thing every few seconds, monitoring with a steady rhythm, and trackers
that put a new id into every name. Standard library only.
"""

import argparse
import random
import struct
import uuid

A, PTR, MX, TXT, AAAA, SRV, HTTPS = 1, 12, 15, 16, 28, 33, 65
WORDS = "mail web api cdn img static assets login auth app shop news video maps drive docs calendar photos update time ntp vpn intranet print files wiki git build test stage prod db cache search blog help support status media edge gateway".split()
SITES = [f"{a}{b}.{t}" for a in "blue green north river stone cloud data home sun star".split() for b in "works bank shop media soft line hub base".split() for t in ("com", "net", "org", "com.tr", "de")]


def name(text):
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0"


def frame(src, dst, sport, dport, payload):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes(src), bytes(dst))
    return b"\2" * 12 + b"\x08\x00" + ip + udp


def record(kind, rnd):
    data = {
        A: bytes(rnd.randrange(256) for _ in range(4)), AAAA: bytes(rnd.randrange(256) for _ in range(16)),
        PTR: name("host-" + str(rnd.randrange(999)) + ".isp.example"), MX: b"\0\x0a" + name("mx1.mailhost.example"),
        TXT: (lambda t: bytes([len(t)]) + t)(b"v=spf1 include:_spf.mailhost.example include:spf.protection.example ~all" * rnd.randrange(1, 4))[:250],
        SRV: b"\0\0\0\x64\x01\x85" + name("dc1.corp.example"), HTTPS: b"\0\x01\0\0\x01\0\x06\x02h2\x02h3",
    }[kind]
    if kind == TXT:
        data = bytes([len(data) - 1]) + data[1:]
    return b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 300, len(data)) + data


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("--clients", type=int, default=40)
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    rnd = random.Random(a.seed)
    events = []  # time, client, name, type, exists
    ask = lambda t, c, n, k=A, ok=True: events.append((t, c, n, k, ok))
    hexid = lambda n: "".join(rnd.choice("0123456789abcdef") for _ in range(n))
    alnum = lambda n: "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))
    day = 8 * 3600
    for c in range(10, 10 + a.clients):
        for _ in range(rnd.randrange(250, 700)):  # browsing
            t, site = rnd.random() * day, rnd.choice(SITES)
            host = rnd.choice(WORDS) + (str(rnd.randrange(9)) if rnd.random() < 0.2 else "")
            for kind in (A, AAAA, HTTPS)[: rnd.randrange(1, 4)]:
                ask(t + rnd.random() * 0.01, c, f"{host}.{site}", kind)
        for _ in range(rnd.randrange(20, 90)):  # delivery networks: every site its own random host
            ask(rnd.random() * day, c, f"d{alnum(13)}.cloudfront.net")
        for _ in range(rnd.randrange(20, 60)):
            ask(rnd.random() * day, c, f"rr{rnd.randrange(1, 9)}---sn-{alnum(8)}-{alnum(4)}.googlevideo.com")
        for _ in range(rnd.randrange(0, 40)):  # cloud resources with ids in their names
            ask(rnd.random() * day, c, f"{uuid.UUID(int=rnd.getrandbits(128))}.queue.core.cloudstore.example")
        for _ in range(rnd.randrange(0, 60)):  # a tracker with a new id in every name
            ask(rnd.random() * day, c, f"{hexid(16)}.t.tracker.example")
        for _ in range(6):  # a browser testing whether the network lies about names
            ask(rnd.random() * day, c, alnum(10), A, False)
    for i in range(3000):  # mail server and block lists
        q = ".".join(str(rnd.randrange(256)) for _ in range(4))
        t = i * day / 3000 + rnd.random()
        ask(t, 2, f"{q}.zen.spamhaus.org", A, rnd.random() < 0.3)
        ask(t, 2, f"{q}.bl.blocklist.example", TXT, rnd.random() < 0.3)
        ask(t, 2, f"{q}.in-addr.arpa", PTR)
        site = rnd.choice(SITES)
        ask(t, 2, f"{site}", MX)
        ask(t, 2, f"{site}", TXT)
        ask(t, 2, f"s{rnd.randrange(20)}._domainkey.{site}", TXT)
        ask(t, 2, f"_dmarc.{site}", TXT)
    for i in range(int(day / 5)):  # a device that asks the same thing every five seconds
        ask(i * 5.0, 3, "telemetry.vendor.example")
    for i in range(int(day / 60)):  # monitoring that walks through forty hosts, once a minute
        ask(i * 60.0, 4, f"srv{i % 40:02d}.monitoring.example")
    for i in range(400):  # office directory
        ask(rnd.random() * day, rnd.randrange(10, 10 + a.clients), f"_ldap._tcp.site{rnd.randrange(4)}._sites.dc._msdcs.corp.example", SRV)

    events.sort()
    with open(a.out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

        def write(t, packet):
            t += 1766390400
            f.write(struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(packet), len(packet)) + packet)

        for i, (t, c, n, kind, ok) in enumerate(events):
            question = name(n) + struct.pack(">HH", kind, 1)
            port, server, client = 20000 + i % 40000, (10, 0, 0, 1), (10, 0, c >> 8, c & 255)
            write(t, frame(client, server, port, 53, struct.pack(">HHHHHH", i & 65535, 0x0100, 1, 0, 0, 0) + question))
            answers = [record(kind, rnd) for _ in range(rnd.randrange(1, 4))] if ok else []
            head = struct.pack(">HHHHHH", i & 65535, 0x8180 if ok else 0x8183, 1, len(answers), 0, 0)
            write(t + 0.01, frame(server, client, 53, port, head + question + b"".join(answers)))
    print(f"{len(events)} questions of {a.clients + 3} clients")


main()
