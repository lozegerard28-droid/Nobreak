"""scan.py - index lineaire rapide de __text (capstone) pour callers / refs."""
import os, sys, re
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lib import load

class Scan:
    def __init__(self, img=None):
        self.img = img or load()
        md = self.img.cs()
        text = self.img.read(self.img.text_va, self.img.text_size)
        self.ins = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(text, self.img.text_va)]
        self.by_va = {a: k for k, (a, m, o) in enumerate(self.ins)}
        self._bl = None
    def bl_callers(self, target):
        out = []
        for a, m, o in self.ins:
            if m == "bl" and o == "#%#x" % target:
                out.append(a)
        return out
    def adrp_refs(self, target, window=6):
        """trouve les fonctions (start) qui referencent target via adrp/add (approx)."""
        out = []
        page = {}
        for k, (a, m, o) in enumerate(self.ins):
            if m == "adrp":
                mm = re.match(r"(x\d+), #(0x[0-9a-f]+)$", o)
                if mm: page[mm.group(1)] = int(mm.group(2), 16)
            elif m in ("add", "ldr", "ldrb", "ldrh", "ldrsw") and "#" in o:
                mm = re.match(r"x\d+, (x\d+), #(0x[0-9a-f]+)$", o)
                if mm and mm.group(1) in page and page[mm.group(1)] + int(mm.group(2), 16) == target:
                    out.append((self.img.func_start(a), a))
        return out
