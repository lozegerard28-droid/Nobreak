#!/usr/bin/env python3
"""syscall-hijack-static — lecture statique de la table aSyscall (libsqlite3 27.3)
et de TOUS ses sites de chargement/appel dans __text.

Lancer avec le venv qui a capstone + lief :
    /tmp/nb-ios-venv/bin/python scripts/scan_asyscall.py > out/scan_asyscall.txt

Sources (lecture seule) :
  /tmp/nb-ios-sqlite/out/libsqlite3.dylib   (iOS 27.3 24C69, sha256 9e269802…, base 0x19e790000)
  /tmp/sqllog-static/dsc/<image>            (39 images du dsc pour nommer les cibles)
Aucun test iPhone, aucune émulation : lecture seule des binaires.
"""
import os
import struct
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "jop-step2", "scripts"))
from lib import Image  # noqa: E402
import lief  # noqa: E402

DSC_DIR = os.environ.get("DSC_DIR", "/tmp/sqllog-static/dsc")
ASYS_BASE = 0x1ef3aaaa0
N_ENTRIES = 29
STRIDE = 0x18

img = Image()

# ---------------------------------------------------------------- noms d'images
_dsc = []          # (start, end, name, exports_sorted, export_addrs, export_names)
_dsc_loaded = False


def load_dsc():
    global _dsc_loaded
    if _dsc_loaded:
        return
    _dsc_loaded = True
    if not os.path.isdir(DSC_DIR):
        return
    for fn in sorted(os.listdir(DSC_DIR)):
        p = os.path.join(DSC_DIR, fn)
        if not os.path.isfile(p):
            continue
        try:
            m = lief.MachO.parse(p)[0]
        except Exception:
            continue
        if m is None:
            continue
        try:
            exps = {f.address: f.name for f in m.exported_functions}
        except Exception:
            exps = {}
        addrs = sorted(exps)
        names = [exps[a] for a in addrs]
        for s in m.segments:
            if s.name in ("__TEXT", "__DATA_CONST", "__AUTH_CONST", "__AUTH", "__DATA"):
                _dsc.append((s.virtual_address, s.virtual_address + max(s.virtual_size, s.file_size),
                             fn, addrs, names))
    _dsc.sort()


def va_info(va):
    """(image, symbole) pour une adresse absolue du cache partagé."""
    load_dsc()
    for start, end, fn, addrs, names in _dsc:
        if start <= va < end:
            sym = "-"
            if addrs:
                import bisect
                k = bisect.bisect_right(addrs, va) - 1
                if k >= 0 and va - addrs[k] <= 0x4000:
                    sym = names[k] + ("+%d" % (va - addrs[k]) if va != addrs[k] else "")
            return fn, sym
    return "-", "-"


def dec_signed(w):
    if w == 0:
        return None
    if (w >> 63) & 1:
        return 0x180000000 + (w & 0xffffffff)
    if (w >> 62) == 0:
        return 0x180000000 + (w & 0xffffffff)
    return None


def cstr(va, n=64):
    b = img.read(va, n)
    return b.split(b"\0")[0].decode("latin1") if b else None


# ---------------------------------------------------------------- table aSyscall
def table():
    rows = []
    for i in range(N_ENTRIES):
        va = ASYS_BASE + STRIDE * i
        w0, w1, w2 = struct.unpack("<QQQ", img.read(va, 24))
        nva = dec_signed(w0)
        name = cstr(nva) if nva else "?"
        tgt = dec_signed(w1)
        imgname, sym = va_info(tgt) if tgt else ("NULL", "NULL")
        rows.append(dict(i=i, slot=va + 8, name=name, raw=w1, tgt=tgt,
                         img=imgname, sym=sym, pdefault=w2, name_va=nva))
    return rows


# ---------------------------------------------------------------- scan __text
def parse_mem(op):
    """'x8, [x24, #0x18]' -> ('x8','x24',0x18) ; sinon None."""
    import re
    m = re.match(r"^(x\d+|w\d+|xzr|wzr),\s*\[(x\d+|sp)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]$", op.strip())
    if not m:
        return None
    off = int(m.group(3), 0) if m.group(3) else 0
    return m.group(1), m.group(2), off


def scan_calls(rows):
    slot2i = {r["slot"]: r["i"] for r in rows}
    slot_lo = ASYS_BASE
    slot_hi = ASYS_BASE + STRIDE * N_ENTRIES
    events = []
    starts = img.starts
    md_ins = {}
    # flux d'instructions complet (linéaire, skipdata)
    stream = img.dis_stream(img.text_va, img.text_va + img.text_size)
    idx_of = {a: k for k, (a, _m, _o) in enumerate(stream)}

    # découpe par fonction
    import bisect
    bounds = list(starts) + [img.text_va + img.text_size]

    pos = 0
    n = len(stream)
    cur_func = None
    regs = {}

    def setr(r, v):
        regs[r] = v

    def get(r):
        v = regs.get(r)
        if v is None and r and r[0] == "w":
            v = regs.get("x" + r[1:])
        return v

    for (va, mn, op) in stream:
        # changement de fonction -> reset
        while pos < len(bounds) - 1 and va >= bounds[pos + 1]:
            pos += 1
        fstart = bounds[pos]
        if fstart != cur_func:
            cur_func = fstart
            regs = {}
        if mn == "adrp":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2 and parts[1].startswith("#"):
                setr(parts[0], int(parts[1][1:], 0))
        elif mn == "add":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 3 and parts[1] in regs and parts[2].startswith("#"):
                base = regs.get(parts[1])
                if isinstance(base, int):
                    setr(parts[0], base + int(parts[2][1:], 0))
                else:
                    setr(parts[0], None)
            elif len(parts) == 3:
                setr(parts[0], None)
        elif mn == "sub":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 3 and isinstance(regs.get(parts[1]), int) and parts[2].startswith("#"):
                setr(parts[0], regs[parts[1]] - int(parts[2][1:], 0))
        elif mn == "mov":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2 and parts[0].startswith("x"):
                setr(parts[0], regs.get(parts[1]))
        elif mn == "ldr":
            pm = parse_mem(op)
            if pm:
                dst, base, off = pm
                bv = regs.get(base)
                if isinstance(bv, int):
                    addr = bv + off
                    if slot_lo <= addr < slot_hi and dst.startswith("x"):
                        k = idx_of.get(va)
                        # contexte avant + recherche du blraaz
                        ctx_before = stream[max(0, k - 10):k + 1]
                        br_k, br_va, br_mn, br_op = None, None, None, None
                        for j in range(k + 1, min(n, k + 60)):
                            (a2, m2, o2) = stream[j]
                            if a2 >= bounds[pos + 1]:
                                break
                            if m2 in ("blraaz", "blr", "braaz") and o2.strip().split(",")[0].strip() == dst:
                                br_k, br_va, br_mn, br_op = j, a2, m2, o2
                                break
                            # réécriture du registre ?
                            d = o2.split(",")[0].strip()
                            if m2 in ("ldr", "ldp", "mov", "adrp", "add", "sub", "bl", "ldur") and d == dst:
                                break
                        ctx_after = stream[k + 1: (br_k + 1)] if br_k else []
                        events.append(dict(func=fstart, load_va=va, slot=addr, i=slot2i.get(addr),
                                           dst=dst, br_va=br_va, br_mn=br_mn,
                                           ctx_before=ctx_before, ctx_after=ctx_after))
                    if addr in slot2i and dst.startswith("x"):
                        setr(dst, ("loaded", slot2i.get(addr)))
                    else:
                        setr(dst, None)
                else:
                    setr(dst, None) if dst.startswith("x") else None
        elif mn in ("ldp",) or mn in ("bl", "blr", "blraaz", "ret", "b", "br", "braaz"):
            if mn.startswith("bl") and not mn.startswith("blr"):
                for r in ("x0", "x1", "x2", "x3", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"):
                    regs.pop(r, None)
            else:
                for r in ("x0", "x1", "x2", "x3", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"):
                    regs.pop(r, None)
        elif mn in ("cbz", "cbnz", "tbz", "tbnz", "cmp", "tst"):
            pass
        else:
            # toute autre instruction : oublie les destinations évidentes x*
            d = op.split(",")[0].strip()
            if d.startswith("x") and mn not in ("stp", "str", "stur", "paciza", "adr"):
                regs.pop(d, None)
    return events


def fmt_ctx(ins_list, mark=None):
    out = []
    for (a, m, o) in ins_list:
        s = "    %#x  %-8s %s" % (a, m, o)
        out.append(s)
    return out


def main():
    rows = table()
    print("=" * 90)
    print("1) Table aSyscall de libsqlite3 27.3 (base %#x, 29 entrees, pas 0x18)" % ASYS_BASE)
    print("   [zName ptr non signe] [pCurrent signe auth=1 cle IA div=0] [pDefault = 0 dans le fichier]")
    for r in rows:
        t = ("%#x" % r["tgt"]) if r["tgt"] else "NULL"
        print("  i=%2d slot=%#x name=%-13s pCurrent=%-12s word=%#018x  %-24s %s" %
              (r["i"], r["slot"], r["name"], t, r["raw"], r["img"], r["sym"]))
    events = scan_calls(rows)
    print()
    print("=" * 90)
    print("2) Sites de lecture des slots pCurrent dans __text de libsqlite3 (et appel blraaz)")
    by_slot = {}
    for e in events:
        by_slot.setdefault(e["i"], []).append(e)
    for r in rows:
        ev = by_slot.get(r["i"], [])
        print()
        print("--- aSyscall[%d] %-13s slot=%#x  pCurrent=%s  : %d chargement(s)" %
              (r["i"], r["name"], r["slot"], ("%#x" % r["tgt"]) if r["tgt"] else "NULL", len(ev)))
        for e in sorted(ev, key=lambda x: x["load_va"]):
            br = ("%#x %s %s" % (e["br_va"], e["br_mn"], "x")) if e["br_va"] else "PAS DE BRANCH TROUVE"
            print("  dans func %#x : ldr a %#x (dst %s) -> %s" % (e["func"], e["load_va"], e["dst"], br))
            print("    -- avant :")
            for line in fmt_ctx(e["ctx_before"]):
                print("  " + line)
            if e["ctx_after"]:
                print("    -- apres :")
                for line in fmt_ctx(e["ctx_after"]):
                    print("  " + line)
    # TSV resume
    out_tsv = os.path.join(HERE, "..", "out", "asyscall_callsites.tsv")
    with open(out_tsv, "w") as f:
        f.write("i\tname\tslot\tpCurrent\tfunc\tload_va\tbr_va\tbr_mn\n")
        for r in rows:
            for e in sorted(by_slot.get(r["i"], []), key=lambda x: x["load_va"]):
                f.write("%d\t%s\t%#x\t%s\t%#x\t%#x\t%s\t%s\n" %
                        (r["i"], r["name"], r["slot"], ("%#x" % r["tgt"]) if r["tgt"] else "NULL",
                         e["func"], e["load_va"], e["br_va"] or 0, e["br_mn"] or "-"))
    print()
    print("TSV ecrit : %s (%d lignes)" % (out_tsv, len(events)))


if __name__ == "__main__":
    main()
