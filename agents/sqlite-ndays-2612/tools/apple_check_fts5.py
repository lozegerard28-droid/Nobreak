#!/usr/bin/env python3
"""apple_check_fts5.py - targeted static check of three FTS5 fixes in the iOS 27.3
libsqlite3.dylib (sha256 9e269802..., source-id 2026-04-09 12:25:13 8fa8248e...aapl).

Run with the capstone/LIEF venv and the disasm toolkit (agents/ios-sqlite/tools):
    LIBSQLITE=/tmp/nb-ios-sqlite/out/libsqlite3.dylib /tmp/nb-ios-venv/bin/python apple_check_fts5.py

Functions are identified without symbols by their use of the FTS5 error strings
("fts5: corruption in table/page/found reading blob ..."):
  fts5LeafRead        0x19e8f4630  (wrapper around fts5DataRead 0x19e8f3e64; references ROWID string)
  fts5ChunkIterate    0x19e90181c  (refs IDX string; loads pSeg->nPos [x1+0x78], pLeaf->szLeaf [x8+0xc],
                                    calls xChunk via blraaz x20)
  fts5SegIterSeekInit 0x19e8fb594  (inlined fts5LeafSeek; 5 ITER refs; prepares the %_idx seek SQL)
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

FTS5_LEAFREAD = 0x19E8F4630
FTS5_CHUNKITERATE = 0x19E90181C
FTS5_SEEKINIT = 0x19E8FB594


def show(img, st, lo=None, hi=None, title=""):
    ins = img.dis_func(st)
    print("== %s (0x%x, size 0x%x, %d insns)" % (title, st, img.func_end(st) - st, len(ins)))
    for va, mn, op in ins:
        if lo is not None and not (lo <= va <= hi):
            continue
        print("  %#x: %-8s %s" % (va, mn, op))
    print()


def main():
    img = Image()
    print("dylib", img.path, "source-id check:")
    for va, s in img.find_strings("2026-04-09"):
        print("  string %r at %#x" % (s[:80], va))

    show(img, FTS5_LEAFREAD, 0x19E8F4650, 0x19E8F4688,
         "fts5LeafRead: nn>=4 -> reload szLeaf; reject szLeaf<4 || szLeaf>nn (3.53.2/3.54 fix PRESENT)")

    show(img, FTS5_CHUNKITERATE, FTS5_CHUNKITERATE, 0x19E9018BC,
         "fts5ChunkIterate: nChunk=MIN(nPos, szLeaf-iLeafOffset) in x23, then directly to blraaz x20:"
         " NO 'nChunk<0' guard (02e598c973 / 3.55 fix ABSENT)")

    # seek init / inlined leaf seek: the szLeaf recompute check and the (iOff+nNew)>n check
    show(img, FTS5_SEEKINIT, 0x19E8FBC60, 0x19E8FBCC8,
         "fts5SegIterSeekInit (inlined fts5LeafSeek): szLeaf>=4 && szLeaf<=nn check (May-11 fix PRESENT)")
    show(img, FTS5_SEEKINIT, 0x19E8FBCD8, 0x19E8FBD04,
         "fts5SegIterSeekInit (inlined fts5LeafSeek): (iOff+nNew)>n -> ITER corrupt (May-11 fix PRESENT)")


if __name__ == "__main__":
    main()
