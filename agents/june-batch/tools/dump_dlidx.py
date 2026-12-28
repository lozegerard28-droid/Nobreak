#!/usr/bin/env python3
"""dump_dlidx.py - desassemble fts5DlidxLvlPrev (0x19e8f474c, 27.3) : extrait de preuve
de l'absence du correctif trunk-seul 9d0e394080 (62d17739bc27, 01/06/2026).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lib import load  # noqa: E402

F = 0x19E8F474C

img = load()
ins = img.dis_func(F)
print("dylib:", img.path)
print("fts5DlidxLvlPrev : %#x..%#x (%d insns)" % (F, img.func_end(F), len(ins)))
print("champs Fts5DlidxLvl : pData+0, iOff+8, bEof+0xc, iFirstOff+0x10, iLeafPgno+0x14, iRowid+0x18")
for va, mn, op in ins:
    mark = ""
    if va in (0x19E8F4798, 0x19E8F479C, 0x19E8F47A8, 0x19E8F47AC, 0x19E8F47C8,
              0x19E8F47CC, 0x19E8F47D0, 0x19E8F47D4, 0x19E8F47D8):
        mark = "   # <-- boucle sans borne nn (correctif absent)"
    print("  %#x: %-8s %s%s" % (va, mn, op, mark))
