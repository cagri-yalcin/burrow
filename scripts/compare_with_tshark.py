"""Compares what burrow reads from captures with what Wireshark's tshark reads.

    python3 scripts/compare_with_tshark.py target/release/burrow FILE.pcap ...

For every client and domain that burrow lists: number of questions, of each record
type, and of different names must be the same. Needs tshark.
"""

import collections
import json
import subprocess
import sys

SECOND = set("com co net org gov edu ac gen web bel k12 or ne go gob mil info biz".split())
KINDS = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 25: "KEY", 28: "AAAA", 33: "SRV", 43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA"}


def tshark(path):
    fields = ["ip.src", "ipv6.src", "dns.qry.name", "dns.qry.type"]
    command = ["tshark", "-r", path, "-Y", "dns.flags.response==0 && (udp.dstport==53 || tcp.dstport==53)", "-T", "fields", "-E", "occurrence=f"]
    out = subprocess.run(command + [x for f in fields for x in ("-e", f)], capture_output=True, check=True).stdout
    seen = collections.defaultdict(lambda: [0, set(), collections.Counter()])
    for line in out.split(b"\n"):
        parts = line.split(b"\t")
        if len(parts) != 4:
            continue
        name = parts[2].split(b".")
        text = [p.lower().decode("latin1") for p in name]
        keep = 3 if len(text) > 2 and len(text[-1]) == 2 and text[-2] in SECOND else 2
        entry = seen[(parts[0] or parts[1]).decode(), ".".join(text[-keep:])]
        entry[0] += 1
        entry[1].add(parts[2])
        entry[2][KINDS.get(int(parts[3], 0), f"TYPE{int(parts[3], 0)}")] += 1
    return seen


tool, *files = sys.argv[1:]
checked = wrong = questions = 0
for path in files:
    ours = json.loads(subprocess.run([tool, "--json", path], capture_output=True, check=True).stdout)
    theirs = tshark(path)
    for d in ours["domains"]:
        checked += 1
        count, names, kinds = theirs[d["client"], d["domain"]]
        questions += count
        mine = (d["queries"], d["types"], d["names"])
        # tshark replaces bytes that are not text, so different names may look the same there.
        plain = "\\x" not in d["example"]
        if mine[:2] != (count, dict(kinds)) or (plain and mine[2] != len(names)):
            wrong += 1
            print(f"{path}: {d['client']} {d['domain']}: burrow {mine}, tshark {(count, dict(kinds), len(names))}")
print(f"{checked - wrong} of {checked} client and domain pairs agree with tshark ({questions} questions)")
sys.exit(1 if wrong or not checked else 0)
