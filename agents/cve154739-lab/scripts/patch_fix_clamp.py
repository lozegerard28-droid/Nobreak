#!/usr/bin/env python3
"""Counter-test patch: apply the upstream pgsz clamp of the CVE-2026-154739 fix
(commit 2f98790dd224128726c92a5771334d50fbab5f3a / Fossil bbbd431a20:
`pConfig->pgsz = MIN(pgsz, 0xFFFF - FTS5_DATA_PADDING)` = 65515).

Usage: patch_fix_clamp.py <copy_of_sqlite3.c>
"""
import sys

p = sys.argv[1]
s = open(p).read()
old = "      pConfig->pgsz = pgsz;"
new = "      pConfig->pgsz = pgsz<65515 ? pgsz : 65515; /* NB lab counter-test: upstream clamp 0xFFFF-20 */"
assert s.count(old) == 1, s.count(old)
s = s.replace(old, new)
open(p, "w").write(s)
print("patch_fix_clamp: ok")
