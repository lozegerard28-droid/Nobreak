"""multi.py — disassemble a VA in the /tmp/sqllog-static/dsc images (read-only helper)."""
import glob, os, sys, struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
DSC = os.environ.get("SQLLOG_DSC", "/tmp/sqllog-static/dsc")
class M:
    def __init__(self):
        self.imgs = []
        for p in sorted(glob.glob(os.path.join(DSC, "*"))):
            if os.path.isfile(p) and os.path.getsize(p) > 4096:
                try:
                    import lief
                    mo = lief.MachO.parse(p); m = mo.at(0) if hasattr(mo, "at") else mo
                    secs = [(s.virtual_address, s.virtual_address + s.size, s.offset) for s in m.sections if s.size]
                    self.imgs.append((os.path.basename(p), open(p, "rb").read(), secs))
                except Exception:
                    pass
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    def off(self, va):
        for name, data, secs in self.imgs:
            for a, b, o in secs:
                if a <= va < b:
                    return name, data, o + (va - a)
        return None, None, None
    def read(self, va, n):
        name, data, o = self.off(va)
        return data[o:o+n] if data else b""
    def dis(self, va, n=25, stop=True):
        name, data, o = self.off(va)
        out = []
        for i in self.md.disasm(data[o:o + n * 4], va):
            out.append("%x: %-8s %s" % (i.address, i.mnemonic, i.op_str))
            if stop and i.mnemonic in ("ret", "retab", "retaa"):
                break
        return name, out
    def u64(self, va):
        b = self.read(va, 8); return struct.unpack("<Q", b)[0] if len(b) == 8 else None
    def symtab(self):
        import lief
        d = {}
        for name, data, secs in self.imgs:
            pass
        return d
def dec_word(w):
    a = w >> 63; key = (w >> 49) & 3; div = (w >> 32) & 0xffff; t = w & 0xffffffff
    if a and t: return "S(0x%x) key=%d div=%d" % (0x180000000 + t, key, div)
    return hex(w)
