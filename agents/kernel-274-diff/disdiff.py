#!/usr/bin/env python3
"""Disassemble an old/new function pair with `ipsw macho disass` and show a normalised diff.

Usage: python3 disdiff.py <entry> <old_addr> <old_size> <new_addr> <new_size> <outprefix>
Writes <outprefix>.old.txt, <outprefix>.new.txt, <outprefix>.diff.txt
"""
import difflib
import os
import re
import subprocess
import sys

IPSW = "/tmp/ipsw/ipsw"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
OLD = os.path.join(ROOT, "lab/13pro/27.3-24C69/kernelcache.bin")
NEW = os.path.join(ROOT, "lab/13pro/27.4b1-24D5036h/kernelcache.bin")
INSN_RE = re.compile(r"^(0x[0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*(.*)$")
ADDR_RE = re.compile(r"0xfffffff[0-9a-f]+")


def dis(binpath, entry, addr, size):
    count = max(size // 4, 1)
    cmd = [IPSW, "macho", "disass", binpath, "-t", entry, "--vaddr", hex(addr), "--count", str(count), "--no-color"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    lines = []
    for ln in out.splitlines():
        m = INSN_RE.match(ln)
        if m:
            a = int(m.group(1), 16)
            text = ADDR_RE.sub("TGT", m.group(2).strip())
            lines.append((a, m.group(1), m.group(2).strip(), text))
    return out, lines


def main():
    entry, oa, osz, na, nsz, prefix = sys.argv[1:7]
    oa, osz, na, nsz = int(oa, 0), int(osz, 0), int(na, 0), int(nsz, 0)
    raw_o, lo = dis(OLD, entry, oa, osz)
    raw_n, ln = dis(NEW, entry, na, nsz)
    os.makedirs(os.path.dirname(prefix) or ".", exist_ok=True)
    open(prefix + ".old.txt", "w").write(raw_o)
    open(prefix + ".new.txt", "w").write(raw_n)
    so = [x[3] for x in lo]
    sn = [x[3] for x in ln]
    diff = list(difflib.unified_diff(so, sn, fromfile="old", tofile="new", lineterm="", n=3))
    with open(prefix + ".diff.txt", "w") as f:
        # map diff lines back to addresses where possible
        f.write("\n".join(diff) + "\n")
        f.write("\n\n== old instructions ==\n")
        for a, hs, raw, t in lo:
            f.write(f"{hs}: {raw}\n")
        f.write("\n== new instructions ==\n")
        for a, hs, raw, t in ln:
            f.write(f"{hs}: {raw}\n")
    print(f"### {entry} {hex(oa)}->{hex(na)} insns {len(lo)}->{len(ln)}; diff lines {len(diff)}")
    for d in diff[:80]:
        print(d)


if __name__ == "__main__":
    main()
