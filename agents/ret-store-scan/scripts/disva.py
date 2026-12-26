#!/usr/bin/env python3
"""disva.py - disassemble a VA range from the dsc images / libsqlite3.
usage: disva.py <hex_va> [n_insn]   (or: disva.py -f <hex_va> to show the whole function)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
sys.path.insert(0, os.path.join(REPO, "agents", "x2-sites-scan", "scripts"))
import lib3
from lookup import Lookup
lib3.DSC_DIR = os.environ.get("RS_DSC", "/tmp/sqllog-static/dsc")


def main():
    L = Lookup()
    try:
        L.imgs["libsqlite3.dylib"] = lib3.Img("/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
    except Exception as ex:
        print("# libsqlite3:", ex)
    whole = False
    args = sys.argv[1:]
    if args and args[0] == "-f":
        whole = True
        args = args[1:]
    va = int(args[0], 16)
    n = int(args[1]) if len(args) > 1 else 40
    im = None
    for nm, m in L.imgs.items():
        if m.text_va is not None and m.text_va <= va < m.text_hi:
            im = m
            break
    if im is None:
        print("VA 0x%x not in any image" % va)
        return
    end = im.func_end(va) if whole else min(va + 4 * n, im.text_hi)
    print("; %s  func 0x%x..0x%x  sym=%s  img=%s" % (os.path.basename(im.path), va, im.func_end(va), L.sym(va), im.name))
    for (a, mn, ops) in im.dis_stream(va, end):
        tgt = ""
        o = ops.strip()
        if mn in ("bl", "b", "b.al") and o.startswith("#"):
            try:
                t = int(o[1:], 16)
                s = L.sym(t) or L.img_of(t) or "?"
                tgt = "   ; %s" % s
            except Exception:
                pass
        print("%x:  %-8s %s%s" % (a, mn, ops, tgt))


if __name__ == "__main__":
    main()
