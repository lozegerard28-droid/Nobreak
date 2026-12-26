#!/usr/bin/env python3
"""Dump all printable strings (>=2 chars) of libsqlite3.dylib with file offsets to
/tmp/sql-surface-static/strings_raw.txt (used by compile_opts.py and the probes)."""
import os, re
DYLIB = '/tmp/nb-ios-sqlite/out/libsqlite3.dylib'
OUT = '/tmp/sql-surface-static/strings_raw.txt'
os.makedirs(os.path.dirname(OUT), exist_ok=True)
data = open(DYLIB, 'rb').read()
with open(OUT, 'w') as f:
    for m in re.finditer(rb'[\x20-\x7e]{2,}', data):
        f.write('%x\t%s\n' % (m.start(), m.group().decode('latin1')))
print('wrote', OUT)
