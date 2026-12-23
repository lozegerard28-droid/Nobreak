#!/usr/bin/env python3
"""Decode the Abraxas Labs hexdb PoC (yeonba-fts5corruptB-4.hexdb) to a binary SQLite file.
Source: https://github.com/abraxas/sqlite-fts5-securedel (lab/yeonba-fts5corruptB-4.hexdb).
Usage: hex2db.py [hexdb] [out.db]"""
import re, sys
src = sys.argv[1] if len(sys.argv) > 1 else "yeonba-fts5corruptB-4.hexdb"
dst = sys.argv[2] if len(sys.argv) > 2 else "poc.db"
size = pagesize = None; page = None; data = None
for line in open(src):
    m = re.match(r'\|\s*size (\d+) pagesize (\d+)', line)
    if m:
        size, pagesize = int(m.group(1)), int(m.group(2)); data = bytearray(size); continue
    m = re.match(r'\|\s*page (\d+) offset (\d+)', line)
    if m: page = int(m.group(1)); continue
    m = re.match(r'\|\s*(\d+):\s*((?:[0-9a-fA-F]{2}\s*)+)', line)
    if m and page is not None and data is not None:
        off = int(m.group(1)); bs = bytes.fromhex(m.group(2).replace(' ', ''))
        base = (page - 1) * pagesize + off
        data[base:base + len(bs)] = bs
open(dst, 'wb').write(data)
print(f"wrote {dst}: {len(data)} bytes, pagesize {pagesize}")
