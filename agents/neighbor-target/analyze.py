#!/usr/bin/env python3
"""Analyse an NB_LOG=1 NB_BT=1 NB_TRACE=1 trace of sim_nb.

Usage: analyze.py <trace.err> [<sim_nb binary>]
Prints:
  - live allocations of class >= 1024 at the first NBMERGE start, by class,
    with the originating SQLite function (resolved with addr2line);
  - the first NBREPORT block (neighbour at merge start/overflow);
  - a summary of all allocation call sites per size class.
"""
import collections
import re
import subprocess
import sys

trace = sys.argv[1]
BIN = sys.argv[2] if len(sys.argv) > 2 else "/tmp/neighbor-target/sim_nb"
lines = open(trace, errors="replace").read().splitlines()

addrs = set()
for l in lines:
    if l.startswith("NBALLOC") and "bt=" in l:
        for a in l.split("bt=")[1].split(","):
            a = a.strip()
            if a:
                addrs.add(int(a, 16))

res = {}
if addrs:
    args = ["addr2line", "-a", "-f", "-C", "-e", BIN] + ["0x%x" % a for a in sorted(addrs)]
    out = subprocess.run(args, capture_output=True, text=True).stdout.splitlines()
    for i in range(0, len(out) - 2, 3):
        try:
            k = int(out[i].strip(), 16)
        except ValueError:
            continue
        res[k] = (out[i + 1].strip(), out[i + 2].strip().split("/")[-1])

SKIP = {
    "nb_malloc", "nb_realloc", "nb_free", "sqlite3MemMalloc", "sqlite3MemRealloc",
    "sqlite3MemFree", "sqlite3MemSize", "mallocWithAlarm", "sqlite3Malloc",
    "sqlite3MallocZero", "sqlite3Realloc", "sqlite3_free", "sqlite3_malloc64",
    "sqlite3_realloc64", "sqlite3DbMallocRawNN", "sqlite3DbMallocRaw",
    "sqlite3DbMallocZero", "sqlite3DbMallocRawFinish", "sqlite3DbRealloc",
    "sqlite3DbReallocOrFree", "sqlite3Fts5MallocZero", "fts5IdxMalloc",
    "sqlite3Fts5BufferSize", "sqlite3PageMalloc", "pcache1Alloc",
    "sqlite3VdbeMemGrow", "sqlite3VdbeMemClearAndResize", "sqlite3VdbeMemMakeWriteable",
    "sqlite3VdbeMemGrow", "sqlite3_str_append", "sqlite3StrAccumFinish",
}


def role(bt):
    names = []
    for a in bt:
        a = a.strip()
        if not a:
            continue
        f, loc = res.get(int(a, 16), ("?", "?"))
        names.append((f, loc))
    for f, loc in names:
        if f not in SKIP and f not in ("?", "memcpy", "memset"):
            return f + ":" + loc
    return names[-1][0] + ":" + names[-1][1] if names else "?"


seqinfo = {}
events = []
start_idx = None
for idx, l in enumerate(lines):
    if not l.startswith("NBALLOC"):
        if l.startswith("NBMERGE start") and start_idx is None:
            start_idx = idx
        continue
    m = re.match(
        r"NBALLOC seq=(\d+) op=([MFR]) ptr=(\S+) arena=(\S+) off=(\d+) req=(\d+) "
        r"block=(\d+) zone=(\w+) cid=(\d+)", l)
    if not m:
        continue
    s = int(m.group(1))
    op = m.group(2)
    bt = l.split("bt=")[1].split(",") if "bt=" in l else []
    info = {
        "seq": s, "op": op, "ptr": m.group(3), "arena": m.group(4),
        "off": int(m.group(5)), "req": int(m.group(6)), "block": int(m.group(7)),
        "zone": m.group(8), "role": role(bt) if bt else "?", "idx": idx,
    }
    seqinfo[(s, op, m.group(3))] = info
    events.append(info)

# replay up to first NBMERGE start
live = {}
live_at_merge = None
for ev in events:
    if start_idx is not None and ev["idx"] > start_idx:
        break
    if ev["op"] == "M":
        live[ev["ptr"]] = ev
    elif ev["op"] == "R":
        for k in [k for k, v in live.items() if v["seq"] == ev["seq"]]:
            del live[k]
        live[ev["ptr"]] = ev
    elif ev["op"] == "F":
        live.pop(ev["ptr"], None)
live_at_merge = dict(live)

print("trace:", trace)
print("allocations:", len(events), " live at first merge:", len(live_at_merge))
print("\n== live allocations (class >= 1024) at first NBMERGE start ==")
by = collections.defaultdict(list)
for v in live_at_merge.values():
    by[v["block"]].append(v)
for block in sorted(by):
    if block < 1024:
        continue
    roles = collections.Counter(v["role"].split(":")[0] for v in by[block])
    print("class %-6d count=%d  %s" % (block, len(by[block]), dict(roles)))
    for v in sorted(by[block], key=lambda x: x["off"]):
        print("   seq=%-5d off=%-7d req=%-6d %-52s" %
              (v["seq"], v["off"], v["req"], v["role"]))

print("\n== first NBREPORT block ==")
for l in lines:
    if l.startswith("NBMERGE start") or l.startswith("NBMERGE copy OVERFLOW") or \
       l.startswith("NBMERGE merge OVERFLOW") or l.startswith("NBOVERFLOW") or \
       l.startswith("NBREPORT") or l.startswith("  live "):
        print(l[:300])
        if l.startswith("NBREPORT live_same_class"):
            # print the following live lines
            continue
    if l.startswith("NBMERGE end"):
        print(l[:200])
        break

print("\n== all allocation call sites per size class (block >= 1024) ==")
allm = collections.defaultdict(collections.Counter)
for v in events:
    if v["op"] == "M" and v["block"] >= 1024:
        allm[v["block"]][v["role"].split(":")[0] + (":" + v["role"].split(":")[1] if ":" in v["role"] else "")] += 1
for b in sorted(allm):
    print("class %-6d %s" % (b, dict(allm[b])))
