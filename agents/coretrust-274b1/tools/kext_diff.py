#!/usr/bin/env python3
"""CoreTrust / AMFI kext diff helper (iOS 27.3 -> 27.4b1).

- Parses the extracted kext Mach-O files (arm64e, no symbols) with parse_fileset.parse_macho.
- Lists functions from LC_FUNCTION_STARTS and disassembles with capstone.
- Pairs functions between two versions (difflib on normalised instruction hashes, same
  normalisation as agents/kernel-274-diff/funcdiff.py).
- For every changed pair writes an annotated disassembly (.old.txt/.new.txt/.diff.txt).

Usage:
  python3 kext_diff.py <old.macho> <new.macho> <outdir> [--all]

Requires: python3 + capstone (`pip install capstone`).
"""
import difflib
import hashlib
import os
import re
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "kernel-274-diff"))
import parse_fileset as pf  # noqa: E402

ADDR_RE = re.compile(r"0xfffffff[0-9a-f]+")
HEX_RE = re.compile(r"0x[0-9a-f]+")


class Kext:
    def __init__(self, path):
        self.path = path
        self.data = open(path, "rb").read()
        self.info = pf.parse_macho(self.data, 0)
        self.segs = self.info["segs"]
        self.funcs = sorted(self.info["func_starts"])
        self.func_set = set(self.funcs)
        self.func_idx = {a: i for i, a in enumerate(self.funcs)}
        self.sects = []
        for s in self.segs:
            for (sn, addr, size, off) in s["sects"]:
                self.sects.append((s["name"], sn, addr, size, off, s))
        self.stub_sec = self._sect("__auth_stubs")
        self.stub_map = self._build_stubs() if self.stub_sec else {}
        # last function ends at end of __text (first section of __TEXT_EXEC)
        self.text_end = 0
        for s in self.segs:
            if s["name"] == "__TEXT_EXEC":
                for (sn, addr, size, off) in s["sects"]:
                    if sn == "__text":
                        self.text_end = addr + size
        self.size = {}
        for i, a in enumerate(self.funcs):
            nxt = self.funcs[i + 1] if i + 1 < len(self.funcs) else self.text_end
            self.size[a] = nxt - a
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def _sect(self, name):
        for s in self.sects:
            if s[1] == name:
                return s
        return None

    def a2o(self, addr):
        for s in self.segs:
            if s["fileoff"] and s["vmaddr"] <= addr < s["vmaddr"] + s["filesize"]:
                return s["fileoff"] + (addr - s["vmaddr"])
        return None

    def read(self, addr, n):
        o = self.a2o(addr)
        return None if o is None else self.data[o:o + n]

    def section_of(self, addr):
        for (seg, sn, a, size, off, s) in self.sects:
            if size and a <= addr < a + size:
                return "%s.%s" % (seg, sn), addr - a
        return None, None

    def _build_stubs(self):
        """Map stub address -> (stub_index, got_slot_addr, got_slot_index, raw_got_value)."""
        _, _, base, size, off, _ = self.stub_sec
        out = {}
        got = self._sect("__auth_got")
        got_base = got[2] if got else None
        got_size = got[3] if got else 0
        n = size // 16
        for i in range(n):
            addr = base + i * 16
            raw = self.data[off + i * 16: off + i * 16 + 16]
            if len(raw) < 16:
                break
            # adrp x17, page ; add x17, x17, #imm ; ldr x16, [x17] ; braa x16, x17
            w0, w1, w2, w3 = struct.unpack("<4I", raw)
            slot = None
            if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0x7F000000) == 0x11000000:
                immlo = (w0 >> 29) & 3
                immhi = (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & 0x100000:
                    imm -= 0x200000
                page = (addr & ~0xFFF) + (imm << 12)
                imm12 = (w1 >> 10) & 0xFFF
                slot = page + imm12
            val = None
            if slot is not None and got_base and got_base <= slot < got_base + got_size:
                o = self.a2o(slot)
                if o is not None:
                    val = struct.unpack_from("<Q", self.data, o)[0]
            out[addr] = {
                "idx": i,
                "slot": slot,
                "slot_idx": None if slot is None else (slot - got_base) // 8,
                "raw": val,
            }
        return out

    def disasm(self, addr, size):
        o = self.a2o(addr)
        if o is None:
            return []
        raw = self.data[o:o + size]
        return list(self.md.disasm(raw, addr))

    def annotate(self, addr):
        """Return annotated lines [(addr_hex, mnemonic, op_str, comment)] for a function."""
        size = self.size.get(addr, 0)
        insns = self.disasm(addr, size)
        adrp = {}
        out = []
        for ins in insns:
            com = []
            mn = ins.mnemonic
            ops = ins.op_str
            # adrp register tracking
            if mn == "adrp":
                try:
                    rd = int(ops.split(",")[0].strip().lstrip("x"), 10) if ops.split(",")[0].strip().startswith("x") else None
                except ValueError:
                    rd = None
                m = re.search(r"#(-?0x[0-9a-f]+)", ops)
                if m:
                    page = int(m.group(1), 16)
                    if rd is not None:
                        adrp[rd] = page
            elif mn == "add":
                parts = [p.strip() for p in ops.split(",")]
                if len(parts) == 3 and parts[0].startswith("x") and parts[1].startswith("x") and parts[2].startswith("#"):
                    rd = int(parts[0][1:], 10)
                    rn = int(parts[1][1:], 10)
                    imm = int(parts[2][1:], 16) if parts[2][1:].startswith("0x") else int(parts[2][1:], 0)
                    if rn in adrp:
                        tgt = adrp[rn] + imm
                        sec, off = self.section_of(tgt)
                        if sec:
                            com.append("%s+0x%x" % (sec, off))
                        if sec and ("cstring" in sec or "os_log" in sec):
                            b = self.read(tgt, 120)
                            if b:
                                s = b.split(b"\0", 1)[0]
                                try:
                                    com.append("str=%r" % s.decode("utf-8"))
                                except UnicodeDecodeError:
                                    pass
                        elif sec and ("__const" in sec or "__data" in sec):
                            b = self.read(tgt, 24)
                            if b:
                                com.append("data=" + b[:16].hex())
                                if b[:4] == b"\x03\x00\x00\x00" or b[:1] == b"\x00":
                                    qs = struct.unpack("<3Q", b[:24])
                                    com.append("q=%s" % ",".join("%#x" % q for q in qs))
                    # kills adrp tracking on rd if different
                    if rd in adrp and rd != rn:
                        pass
            # branch / PC-relative target annotation
            if mn in ("b", "bl") or mn.startswith("b."):
                m = re.search(r"0x[0-9a-f]+", ops)
                if m:
                    t = int(m.group(0), 16)
                    if t in self.stub_map:
                        st = self.stub_map[t]
                        com.append("stub#%d got[%s] raw=0x%x" % (st["idx"], st["slot_idx"], st["raw"] or 0))
                    elif t in self.func_idx:
                        com.append("F%d" % self.func_idx[t])
                    elif addr <= t < addr + size:
                        com.append("local+0x%x" % (t - addr))
            if mn in ("adrp", "add") and com:
                pass
            out.append(("%#x" % ins.address, mn, ops, "; ".join(com)))
        return out

    def goto_target(self, ins):
        m = re.search(r"0x[0-9a-f]+", ins.op_str)
        return int(m.group(0), 16) if m else None


def norm_insn(w):
    if (w & 0x7C000000) == 0x14000000 or (w & 0x7C000000) == 0x94000000:
        return w & 0xFC000000
    if (w & 0xFF000010) == 0x54000000:
        return w & 0xFF00001F
    if (w & 0x7E000000) == 0x34000000:
        return w & 0xFF00001F
    if (w & 0x7E000000) == 0x36000000:
        return w & 0xFFF8001F
    if (w & 0x9F000000) == 0x10000000:
        return w & 0x9F00001F
    if (w & 0x9F000000) == 0x90000000:
        return w & 0x9F00001F
    if (w & 0x3B000000) == 0x18000000:
        return w & 0xFF00001F
    return w


def norm_insn_loose(w):
    w = norm_insn(w)
    if (w & 0x3B000000) == 0x39000000:
        return w & 0xFFC003FF
    if (w & 0x3B000000) == 0x38000000:
        return w & 0xFFE00FFF
    if (w & 0x1F000000) == 0x11000000:
        return w & 0xFFC003FF
    return w


def func_hashes(k):
    out = []
    for a in k.funcs:
        size = k.size[a]
        o = k.a2o(a)
        words = []
        if o is not None and size:
            raw = k.data[o:o + (size // 4) * 4]
            words = [norm_insn_loose(struct.unpack_from("<I", raw, j)[0]) for j in range(0, len(raw), 4)]
        h = hashlib.blake2b(struct.pack("<%dI" % len(words), *words), digest_size=12).hexdigest() if words else "empty"
        out.append(h)
    return out


def pair_functions(old, new):
    h_old, h_new = func_hashes(old), func_hashes(new)
    sm = difflib.SequenceMatcher(None, h_old, h_new, autojunk=False)
    pairs = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                pairs.append(("equal", i1 + k, j1 + k))
        else:
            on = list(range(i1, i2))
            nn = list(range(j1, j2))
            m = min(len(on), len(nn))
            for k in range(m):
                pairs.append(("changed", on[k], nn[k]))
            for k in on[m:]:
                pairs.append(("removed", k, None))
            for k in nn[m:]:
                pairs.append(("added", None, k))
    return pairs


def fmt_line(rec):
    a, mn, ops, com = rec
    s = "%s: %-9s %-42s" % (a, mn, ops)
    if com:
        s += "  ; " + com
    return s.rstrip()


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)
    old_p, new_p, outdir = sys.argv[1:4]
    only_changed = "--all" not in sys.argv[4:]
    os.makedirs(outdir, exist_ok=True)
    old, new = Kext(old_p), Kext(new_p)
    print("old %s: %d funcs, text %#x" % (os.path.basename(old_p), len(old.funcs), old.text_end))
    print("new %s: %d funcs, text %#x" % (os.path.basename(new_p), len(new.funcs), new.text_end))
    pairs = pair_functions(old, new)
    nchg = 0
    rows = []
    for tag, oi, ni in pairs:
        if tag == "equal" and only_changed:
            continue
        if tag == "equal":
            continue
        nchg += 1
        oa = old.funcs[oi] if oi is not None else None
        na = new.funcs[ni] if ni is not None else None
        osz = old.size.get(oa, 0) if oa else 0
        nsz = new.size.get(na, 0) if na else 0
        oa_s = old.annotate(oa) if oa else []
        na_s = new.annotate(na) if na else []
        # normalised diff text: replace absolute addresses by TGT
        so = [ADDR_RE.sub("TGT", "%s %s" % (r[1], r[2])) for r in oa_s]
        sn = [ADDR_RE.sub("TGT", "%s %s" % (r[1], r[2])) for r in na_s]
        diff = list(difflib.unified_diff(so, sn, fromfile="old", tofile="new", lineterm="", n=3))
        base = "%s_%s" % ("old" if oa is None else ("new" if na is None else "mod"), "%x_%x" % ((oa or 0), (na or 0)))
        with open(os.path.join(outdir, base + ".txt"), "w") as f:
            f.write("== %s: old=%s (%d B) new=%s (%d B) insns %d -> %d\n" % (
                tag, hex(oa) if oa else "-", osz, hex(na) if na else "-", nsz, len(oa_s), len(na_s)))
            f.write("\n== old annotated ==\n")
            for r in oa_s:
                f.write(fmt_line(r) + "\n")
            f.write("\n== new annotated ==\n")
            for r in na_s:
                f.write(fmt_line(r) + "\n")
            f.write("\n== normalised diff ==\n")
            f.write("\n".join(diff) + "\n")
        rows.append((tag, oa, na, osz, nsz, len(oa_s), len(na_s), len(diff)))
        print("%-7s old=%s (%4d B, %3d ins) -> new=%s (%4d B, %3d ins) difflines=%d -> %s.txt" % (
            tag, hex(oa) if oa else "-", osz, len(oa_s), hex(na) if na else "-", nsz, len(na_s), len(diff), base))
    print("changed/new/removed blocks:", nchg)


if __name__ == "__main__":
    main()
