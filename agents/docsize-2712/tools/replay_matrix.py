#!/usr/bin/env python3
"""replay_matrix.py - guard-allocator matrix for the FTS5 docsize over-read.

For a crafted record whose last varint is truncated, run oracle_355 in "guard"
mode (custom SQLite allocator that pads every allocation with PAD bytes of a
chosen value) and compare the count observed through the xColumnSize() retry
(oracle_355 guard <pad> retry <db> 134 -> "rc1=267 n1=X | rc2=0 n2=X") with the
varint model (tools/varint_model.py).

Usage: replay_matrix.py <bin dir> <work dir> <repo agent dir>
Exit 0 if every observed value matches the model.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import varint_model  # noqa: E402

B = sys.argv[1]
W = sys.argv[2]
AG = sys.argv[3]

CASES = [
    # (N, last varint bytes in record, [pad bytes to test])
    (1207, bytes([0x80]), [0, 1, 42, 65, 127, 128, 129, 200, 255]),
    (1208, bytes([0x80, 0x80]), [0, 65, 127, 128, 255]),
    (1204, bytes([0x80] * 5), [0, 65, 128, 255]),
]

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout

fails = 0
rows = []
for N, last, pads in CASES:
    rec = subprocess.run([sys.executable, os.path.join(AG, "pocs", "mkrec.py"), str(N), last.hex()],
                         capture_output=True, text=True).stdout.strip()
    db = os.path.join(W, "g%d.db" % N)
    if os.path.exists(db):
        os.unlink(db)
    sql = subprocess.run([sys.executable, os.path.join(AG, "pocs", "mkdb.py"), db, rec],
                         capture_output=True, text=True).stdout
    subprocess.run([os.path.join(B, "sqlite3_355"), "-bail", db], input=sql,
                   capture_output=True, text=True)
    for pad in pads:
        out = run([os.path.join(B, "oracle_355"), "guard", str(pad), "retry", db, "134"])
        m = re.search(r"rc1=267 n1=(\d+) \| rc2=0 n2=(\d+)", out)
        n, pv = varint_model.predict(last, pad)
        if not m:
            print("FAIL N=%d pad=%d: no retry oracle output:\n%s" % (N, pad, out[:400]))
            fails += 1
            continue
        o1, o2 = int(m.group(1)), int(m.group(2))
        ok = (o1 == o2 == pv)
        if not ok:
            fails += 1
        rows.append("N=%d in-record-bytes=%d pad=%3d: observed n1=n2=%d model value=%d (varint len=%d, OOB bytes read=%d) %s"
                    % (N, len(last), pad, o1, pv, n, max(0, n - len(last)), "OK" if ok else "MISMATCH"))
for r in rows:
    print(r)
print("matrix: %d cases, %d mismatches" % (len(rows), fails))
sys.exit(1 if fails else 0)
