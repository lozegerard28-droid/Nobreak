#!/usr/bin/env python3
"""lookup.py - helper: resolve VAs to symbols across dsc images + libsqlite3 (read-only)."""
import os, sys, bisect
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
import lib3
lib3.DSC_DIR = os.environ.get("X2_DSC", "/tmp/sqllog-static/dsc")

class Lookup:
    def __init__(self):
        self.imgs = lib3.load_images()
        try:
            sq = lib3.Img("/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
            self.imgs[sq.name] = sq
        except Exception as ex:
            print("# libsqlite3:", ex)
        self.syms = {}
        for nm, im in self.imgs.items():
            for va, s in im.exports.items(): self.syms.setdefault(va, (nm, s))
            for va, s in im.syms.items(): self.syms.setdefault(va, (nm, s))
        self.keys = sorted(self.syms)
        self.stubs = {}
        try:
            sp = os.path.join(REPO, "agents", "stubs-resolve", "out", "stub_symbols_all.tsv")
            for i, line in enumerate(open(sp)):
                if i == 0: continue
                q = line.rstrip("\n").split("\t")
                if len(q) >= 5 and q[4]:
                    self.stubs[int(q[0], 16)] = q[4].replace(" (déduit)", " (stub, déduit)")
        except Exception as ex:
            pass
    def img_of(self, va):
        for nm, im in self.imgs.items():
            if im.text_va is not None and im.text_va <= va < im.text_hi: return nm
        return None
    def nearest(self, va, maxd=0x8000):
        i = bisect.bisect_right(self.keys, va) - 1
        if i >= 0 and va - self.keys[i] < maxd:
            nm, s = self.syms[self.keys[i]]
            d = va - self.keys[i]
            return s if d == 0 else "%s+0x%x" % (s, d)
        return None
    def sym(self, va):
        if va in self.syms: return self.syms[va][1]
        if va in self.stubs: return self.stubs[va]
        return self.nearest(va)
