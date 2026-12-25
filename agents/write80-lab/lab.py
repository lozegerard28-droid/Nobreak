#!/usr/bin/env python3
"""lab.py - shared helpers for the write80-lab experiments (run sim_w80, parse dumps)."""
import os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.environ.get("WORK", "/tmp/write80-lab")
SIM = os.path.join(WORK, "sim_w80")
CAN = 0x40000000
AW = os.path.abspath(os.path.join(HERE, "..", "arb-write"))
if AW not in sys.path:
    sys.path.insert(0, AW)


def run(db, outdb, env_extra=None, aslr_off=False, timeout=120):
    env = dict(os.environ, XZ_PIVOT_LOW='%x' % CAN)
    if env_extra:
        env.update(env_extra)
    cmd = [SIM, 'run', db, outdb]
    if aslr_off:
        cmd = ['setarch', os.uname().machine, '-R'] + cmd
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
    return p


def parse_dump(err):
    """returns dict tag -> bytes (0x100) from W80DUMP lines."""
    pages = {}
    for l in err.splitlines():
        m = re.match(r'W80DUMP (\w+) \+([0-9a-f]{3}):((?: [0-9a-f]{2})+)', l)
        if m:
            tag = m.group(1)
            off = int(m.group(2), 16)
            data = bytes(int(x, 16) for x in m.group(3).split())
            pages.setdefault(tag, bytearray(0x600))
            pages[tag][off:off + len(data)] = data
    return {k: bytes(v) for k, v in pages.items()}


def set_extra_old(seed, values, target_off=0x10):
    """Helper: does the 0x100-byte dump page still contain prefill 0xEE outside
    the written dwords?"""
    pass


def hexdump(b, base=0, n=0x60):
    out = []
    for i in range(0, min(len(b), n), 16):
        out.append('%03x: %s' % (base + i, ' '.join('%02x' % x for x in b[i:i + 16])))
    return '\n'.join(out)
