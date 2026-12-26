#!/usr/bin/env python3
"""check_sqllog.py — static facts about the `xSqllog` hook (libsqlite3 iOS 27.3, 9e269802…) and the
targets/dispatchers usable under the 4-argument shape (x0=A0 chosen, x1=db, x2=zExpanded, x3=1).

Run: /tmp/nb-ios-venv/bin/python scripts/check_sqllog.py > out/check_sqllog.txt
Exits 1 if any assertion fails.
"""
import os, sys, struct
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, HERE)
from lib import Img  # noqa: E402
from multi import M, dec_word  # noqa: E402

I = Img()
M_ = M()
FAIL = []

def insn(va):
    name, data, o = M_.off(va)
    if not data:
        return "?", "?"
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for i in md.disasm(data[o:o + 4], va):
        return i.mnemonic, i.op_str
    return "?", "?"

def check(va, expect, why=""):
    mn, op = insn(va)
    got = (mn + " " + op).replace(", ", ",").replace(" ", " ").strip()
    s = got
    ok = (s == expect) or ((mn + " " + op).split()[:1] == [expect.split()[0]] and expect.split()[-1] in op and expect in (mn + " " + op))
    # tolerant compare: normalise whitespace
    norm = lambda x: " ".join(x.replace(",", ", ").split())
    ok = norm(expect) == norm(mn + " " + op)
    if not ok:
        FAIL.append("%s: 0x%x expected [%s] got [%s %s] (%s)" % ("FAIL", va, expect, mn, op, why))
    print("  %s 0x%x: %-8s %s   %s" % ("OK " if ok else "BAD", va, mn, op, why))

def u64(va):
    return I.u64(va) if 0x19e790000 <= va < 0x1f0000000 else M_.u64(va)

def main():
    print("== 0. dylib", I.sha)
    assert I.sha.startswith("9e269802"), "wrong dylib"

    print("\n== 1. sqlite3VdbeReset (0x19e7a69b4) : condition + appel xSqllog")
    for va, s, why in [
        (0x19e7a69ec, "adrp x8, #0x1edec2000", "page xSqllog"),
        (0x19e7a69f0, "ldr x8, [x8, #0x388]", "xSqllog != 0 ?"),
        (0x19e7a69f4, "cbz x8, #0x19e7a6a00", "sinon saute"),
        (0x19e7a69f8, "ldr w8, [x20, #0x34]", "v->rc"),
        (0x19e7a69fc, "cbz w8, #0x19e7a6a64", "rc==0 -> sqllog"),
        (0x19e7a6a64, "ldr x1, [x20, #0x140]", "v->zSql"),
        (0x19e7a6a68, "cbz x1, #0x19e7a6a00", "zSql!=0"),
        (0x19e7a6a70, "bl #0x19e812018", "sqlite3VdbeExpandSql"),
        (0x19e7a6a74, "cbz x0, #0x19e7a6a00", "zExpanded!=0"),
        (0x19e7a6a78, "mov x21, x0", "x21 = zExpanded"),
        (0x19e7a6a84, "ldp x9, x0, [x8]", "x9=xSqllog, x0=pSqllogArg"),
        (0x19e7a6a88, "ldr x1, [x20]", "x1 = db"),
        (0x19e7a6a8c, "mov x2, x21", "x2 = zExpanded"),
        (0x19e7a6a90, "mov w3, #1", "x3 = 1"),
        (0x19e7a6a94, "blraaz x9", "xSqllog(pSqllogArg, db, zExpanded, 1)"),
        (0x19e7a6a98, "ldr x0, [x20]", "db"),
        (0x19e7a6a9c, "mov x1, x21", "zExpanded"),
        (0x19e7a6aa0, "bl #0x19e83206c", "sqlite3DbFree(db, zExpanded)"),
        (0x19e7a69e4, "ldr w8, [x20, #0x30]", "v->pc"),
        (0x19e7a69e8, "tbnz w8, #0x1f, #0x19e7a6a18", "pc<0 -> pas de sqllog"),
    ]:
        check(va, s, why)

    print("\n== 2. les 3 sites qui chargent 0x1edec2388 (xSqllog)")
    for va, s, why in [
        (0x19e790ee8, "ldr x8, [x8, #0x388]", "sqlite3_open_v2"),
        (0x19e790ef4, "ldr x0, [x9, #0x390]", "pSqllogArg"),
        (0x19e790f00, "mov w3, #0", "iStmt=0 (open)"),
        (0x19e790f04, "blraaz x8", "xSqllog(pArg, db, zFilename, 0)"),
        (0x19e81a384, "ldr x8, [x8, #0x388]", "sqlite3_close"),
        (0x19e81a390, "ldr x0, [x9, #0x390]", "pSqllogArg"),
        (0x19e81a398, "mov x2, #0", "zSql=NULL"),
        (0x19e81a39c, "mov w3, #2", "iStmt=2 (close)"),
        (0x19e81a3a0, "blraaz x8", "xSqllog(pArg, db, 0, 2)"),
    ]:
        check(va, s, why)

    print("\n== 3. mots de sqlite3Config (fichier)")
    for a in (0x1edec2370, 0x1edec2378, 0x1edec2380, 0x1edec2388, 0x1edec2390, 0x1edec2398, 0x1edec23a0):
        print("  0x%x = 0x%x" % (a, I.u64(a)))
    assert I.u64(0x1edec2378) == 0 and I.u64(0x1edec2380) == 0
    assert I.u64(0x1edec2388) == 0 and I.u64(0x1edec2390) == 0
    print("  OK xLog/pLogArg/xSqllog/pSqllogArg = 0 dans le fichier")
    print("  section de 0x1edec2388: __DATA_DIRTY (inscriptible) : ", hex(0x1edec2388))

    print("\n== 4. OP_Halt : P1=0 ne loggue pas -> rc=0 (pas de sqlite3_log)")
    for va, s, why in [
        (0x19e7c9340, "str w8, [x28, #0x34]", "p->rc = P1"),
        (0x19e7c9344, "ldr w9, [x22, #8]", "P2"),
        (0x19e7c9348, "strb w9, [x28, #0x108]", "errorAction"),
        (0x19e7c9350, "cbnz w8, #0x19e7c9368", "P1!=0 -> log abort"),
        (0x19e7c9354, "b #0x19e7c97ac", "P1==0 : saute LogAbort"),
        (0x19e7c9368, "ldr w8, [x22, #0xc]", "chemin erreur (P3/P5/P4)"),
        (0x19e7c9798, "ldr w1, [x22, #4]", "P1 -> w1 (LogAbort)"),
        (0x19e7c97a8, "bl #0x19e846e74", "sqlite3VdbeLogAbort"),
    ]:
        check(va, s, why)

    print("\n== 5. appelants de sqlite3VdbeReset (bl 0x19e7a69b4) : 17 sites")
    o = I.off(0x19e790000); code = I.data[o:o + 0x1bc000]; base = 0x19e790000
    callers = []
    for idx in range(0, len(code) - 4, 4):
        w = struct.unpack_from("<I", code, idx)[0]
        if (w & 0xfc000000) == 0x94000000:
            imm = w & 0x3ffffff
            if imm & (1 << 25): imm -= 1 << 26
            if base + idx + imm * 4 == 0x19e7a69b4:
                callers.append(base + idx)
    print("  n =", len(callers))
    for c in callers:
        print("   0x%x  %s" % (c, I.sym_at(c)))
    assert len(callers) == 17

    print("\n== 6. expansion du SQL : sqlite3VdbeExpandSql 0x19e812018 (lit db->nVdbeExec>1)")
    for va, s, why in [
        (0x19e812018, "pacibsp", "entree"),
        (0x19e81203c, "mov x19, x1", "x19 = zRawSql"),
    ]:
        check(va, s, why)
    i = M_.off(0x19e812018)
    # locate the nVdbeExec compare heuristic: ldr w?, [x?, #0x..]; cmp w?,#1 ; branch
    print("  (source 3.54.0 : sqlite3VdbeExpandSql, lignes 96030+ ; branche 'db->nVdbeExec>1' -> prefixe '-- ' par ligne)")

    print("\n== 7. cibles portables (auth=1, key=IA, div=0) : extraits de auth_div0.tsv")
    want = {
        0x180ae4748: "_storePointerAt",
        0x1896c3cc0: "_SecRemoteKeyInit",
        0x1895e4418: "_tls_handshake_ready_callback",
        0x1d539ca0c: "_ep_session_set_seqnum",
        0x187e00ca8: "_Launch",
        0x187e00cf4: "_Execute",
        0x180745814: "___CFFileDescriptorCopyDescription",
        0x180748a50: "___CFMachPortCopyDescription",
        0x1807491d8: "___CFMessagePortCopyDescription",
        0x19e912f98: "libsqlite3 0x19e912f98",
        0x18f3b81c8: "___IOUSBDeviceDataRelease",
        0x1d53505e8: "_ccrng_schedule_timer_read",
        0x19e8c9fe4: "libsqlite3 0x19e8c9fe4",
        0x19e8332ec: "open wrapper",
        0x19e833368: "write wrapper",
        0x19e833394: "pwrite wrapper",
        0x19e83334c: "close wrapper",
    }
    found = {}
    with open(os.path.join(REPO, "agents", "universe2", "out", "auth_div0.tsv")) as f:
        f.readline()
        for l in f:
            p = l.rstrip("\n").split("\t")
            if len(p) < 7: continue
            t = int(p[3], 16)
            if t in want:
                found.setdefault(t, []).append((p[0], p[5], p[6]))
    for t, nm in want.items():
        v = found.get(t, [])
        print("  0x%x %-36s slots=%s" % (t, nm, ",".join(x[0] for x in v[:4])))
        if not v:
            FAIL.append("target 0x%x (%s) absent de auth_div0.tsv" % (t, nm))

    print("\n== 8. code verifie (desassemblage) des cibles utiles")
    print("  -- stockage du pointeur db (x1) ou de zExpanded (x2) ou de 1 (x3) a [A0+off]")
    for va, s, why in [
        (0x1896c3cc0, "str x1, [x0, #0x18]", "_SecRemoteKeyInit : *(u64*)(A0+0x18) = DB"),
        (0x1896c3cc4, "mov w0, #0", ""),
        (0x1896c3cc8, "ret", ""),
        (0x1d539ca0c, "str x1, [x0, #0x40]", "_ep_session_set_seqnum : *(u64*)(A0+0x40) = DB"),
        (0x1895e4418, "cbz w1, #0x1895e4424", "_tls_handshake_ready_callback : w1=low32(DB) ; si !=0"),
        (0x1895e441c, "str w2, [x0, #0x4c]", "*(u32*)(A0+0x4c) = low32(STR)"),
        (0x1895e4420, "ret", ""),
        (0x19e8c9fe4, "str w1, [x0, #0x1e8]", "*(u32*)(A0+0x1e8) = low32(DB)"),
        (0x19e8c9fe8, "mov w0, #0", ""),
        (0x19e8c9fec, "ret", ""),
    ]:
        check(va, s, why)

    print("\n  -- dispatcheurs (fn2 = [A0+off] signe copiable ; x1..x3 de l'appelant conserves)")
    for va, s, why in [
        # ImageIO _Launch / _Execute : fn2([A0+0x18], [A0+0x20], STR, 1)
        (0x187e00ca8, "ldr x8, [x0, #0x10]", "_Launch : fn2 = [A0+0x10]"),
        (0x187e00cc0, "mov x19, x0", ""),
        (0x187e00cc4, "ldr x0, [x0, #0x18]", "x0 = [A0+0x18]"),
        (0x187e00cc8, "ldr x1, [x19, #0x20]", "x1 = [A0+0x20]"),
        (0x187e00ccc, "blraaz x8", "fn2(X0, X1, STR, 1)"),
        (0x187e00ce0, "str w8, [x19, #0x28]", "bit succes -> [A0+0x28]"),
        (0x187e00cf4, "ldr x8, [x0, #0x10]", "_Execute : idem"),
        (0x187e00d10, "ldr x0, [x0, #0x18]", ""),
        (0x187e00d14, "ldr x1, [x19, #0x20]", ""),
        (0x187e00d18, "blraaz x8", "fn2(X0, X1, STR, 1)"),
        # libsqlite3 0x19e912f98 : fn2([A0+0x20], DB, STR, 1)
        (0x19e912f98, "pacibsp", "libsqlite3 dispatcher"),
        (0x19e912fbc, "ldr x8, [x19, #0x10]", "fn2 = [A0+0x10]"),
        (0x19e912fc0, "blraaz x8", "fn2(X0, DB, STR, 1)"),
        # CF copyDescription : fn2(X0, DB, STR, 1)
        (0x180745844, "ldr x0, [x0, #0x50]", "_CFFileDescriptorCopyDescription"),
        (0x180745854, "ldr x8, [x19, #0x68]", "fn2 = [A0+0x68]"),
        (0x18074585c, "blraaz x8", "fn2([A0+0x50], DB, STR, 1)"),
        (0x180748a80, "ldr x0, [x0, #0x40]", "_CFMachPortCopyDescription"),
        (0x180748a90, "ldr x8, [x19, #0x58]", ""),
        (0x180748a98, "blraaz x8", "fn2([A0+0x40], DB, STR, 1)"),
        (0x180749214, "ldr x0, [x19, #0x80]", "_CFMessagePortCopyDescription"),
        (0x18074921c, "ldr x8, [x19, #0x98]", ""),
        (0x180749224, "blraaz x8", "fn2([A0+0x80], DB, STR, 1)"),
        # IOKit tail-call : fn2([A0+0x20], [A0+0x30], [A0+0x28]=fn2, 1)
        (0x18f3b81c8, "ldp x8, x2, [x0, #0x20]", "___IOUSBDeviceDataRelease"),
        (0x18f3b81cc, "ldr x1, [x0, #0x30]", ""),
        (0x18f3b81d0, "mov x0, x8", "x0 = [A0+0x20]"),
        (0x18f3b81d4, "braaz x2", "fn2(X0, X1, fn2, 1)"),
        # libcorecrypto : fn2(A0, DB, STR, 1)
        (0x1d53505e8, "pacibsp", "_ccrng_schedule_timer_read"),
        (0x1d53505f8, "mov x19, x0", ""),
        (0x1d53505fc, "ldr x8, [x0, #0x10]", "fn2 = [A0+0x10]"),
        (0x1d5350600, "blraaz x8", "fn2(A0, DB, STR, 1)"),
        # aSyscall wrappers (utilisables comme fn2 via _Launch : (X0, X1, STR, 1))
        (0x19e833368, "mov x3, x2", "write wrapper : x3=x2.."),
        (0x19e83336c, "mov x2, x1", "x2=x1 (count) ; x1=x2 (buf)"),
        (0x19e833390, "b #0x1a00d1370", "saute au stub _write"),
        (0x19e833394, "mov x4, x3", "pwrite wrapper"),
        (0x19e8333c4, "b #0x1a00d9440", "saute au stub _pwrite"),
        (0x19e83333c, "bl #0x1a00d04f0", "open wrapper -> stub _open"),
    ]:
        check(va, s, why)

    print("\n== 9. resume")
    if FAIL:
        print("ECHEC:", *FAIL, sep="\n  ")
        sys.exit(1)
    print("OK: toutes les assertions passent")

if __name__ == "__main__":
    main()
