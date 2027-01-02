#!/usr/bin/env python3
"""analyze.py - full replay of the db-free-frame sub-agent (wave 34).

Question: on Apple 27.3 the Issue 4 forged VDBE frame (wave 32/33) needs
aVar[0].db = a readable address; NO static address is encodable at nCol<=168
(wave 33).  Can the frame execute with NO known readable address (db = 0,
invalid, PROT_NONE), by removing every Mem.db dereference?  If not, what is
the exact minimal requirement?

Answer established here (lab 3.53.0 patched Apple geometry + simulated XZone,
static 27.3, model):
  * 3 Mem.db dereferences on the minimal path (source + static 27.3):
      (1) sqlite3VdbeMemSetStr on aVar[1] (bind_blob "term<=?"):
          READ db->aLimit[LENGTH] (+0x88); if nByte>limit -> (2);
      (2) sqlite3ErrorToParser inlined: READ db->pParse (+0x158); if
          non-NULL WRITE pParse->rc (+0x18) and pParse->nErr (+0x34);
          if NULL return 18 (no store);
      (3) releaseMemArray on aVar[0..nVar-1] at finalize: READ
          db->pnBytesFreed (+0x338) of aVar[0].db (value only branches:
          !=0 szMalloc loop / ==0 main loop; no db use when szMalloc==0).
      aVar[0].db is NOT read at +0x88/+0x158 (bind_int does not deref it);
      aVar[1].db is NOT read at +0x338 (releaseMemArray uses aVar[0].db).
  * No address-free frame in this path: (3) is unconditional for N=nVar=2
    and aVar[0].db != 0 (db==NULL would read address 0x318 in lab /
    0x338 in Apple).  The only escape (nVar==0 -> releaseMemArray skipped
    at 0x19e806798; or pIndexSelect changed) is not controllable from the
    aOp overflow: pIdxSelect has nVar=2.
  * Setting aVar[1].db = 0 (which WOULD remove (1)+(2), SetStr uses the
    constant limit 0x7ffffffd when db==NULL, static 0x19e793138/0x19e7931b8)
    is NOT encodable at nCol<=168: the 8 zero bytes make the varint walk dip
    to -203 -> nCol>=204 needed; at nCol=204 the lab loses the out=aOp-1024
    adjacency (neighbour = fresh chunk, 0 NBOP).
  * Content requirement relaxed: (3) only needs the address to be MAPPED
    READABLE; the 8-byte value at +0x338 may be zero or any nonzero value
    (fills 0x00 and 0x01 both give VACUUM rc=0, NBOP 73/86, pwn 3 rows).
    (1)+(2) need either aLimit >= nTerm (fill 0x01: iLimit=16843009, no
    pParse read) or pParse==NULL (zero page: iLimit=0 -> rc 18 ignored).
    A garbage page 0xff crashes (WRITE pParse->rc=18 at pParse+0x18 -> addr
    0x17): (2) is a two-field write, not read-only.
  * So the minimal requirement is ONE readable mapped address for aVar[0].db
    (+0x338 only), and for aVar[1].db the same page with aLimit>=nTerm or
    pParse=0; a zero page is sufficient but not necessary.  The address
    problem itself (a known readable address encodable at nCol<=168) is
    unchanged: the only leaked pointer is Fts5Table* (class 80); sampled
    random pointers are canonical+encodable@168 in 0.000-3.1% of cases;
    db = vtab+K stays a hypothesis (dynamic frame needed, not built here).

Checks: static 27.3 instructions (25), model (tail walks / design),
lab runs e1..e10 with sim_dbg (NB_DBTRACE traces).  Exit 0 if all pass.
Usage: /tmp/nb-ios-venv/bin/python tools/analyze.py   (WORK=/tmp/db-free-frame)
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
W = os.environ.get("WORK", "/tmp/db-free-frame")
RUN = os.path.join(W, "run")
LOGS = os.path.join(HERE, "logs")
SIM = os.path.join(W, "sim_dbg")
CLI = os.path.join(W, "sq353")
sys.path.insert(0, TOOLS)
import model  # noqa: E402
import gen  # noqa: E402

os.makedirs(LOGS, exist_ok=True)
os.makedirs(RUN, exist_ok=True)
fails = 0


def ok(cond, msg):
    global fails
    print(("ok   " + msg) if cond else ("FAIL " + msg))
    if not cond:
        fails += 1


def filtered(text):
    keep = ("NBI4 ", "NBOP ", "NBRELMEM", "NBSETSTR", "NBERRTOPARSER",
            "NBSETINT", "NBVMCLEAR", "NBTOOBIG", "SIMSEGV", "VACUUM main",
            "XZOVERFLOW", "XZREPORT next", "NBSAVEPOINT", "NBEXP ")
    out = []
    bt = 0
    for ln in text.splitlines():
        if ln.startswith("NBI4 "):
            pass
        if ln.startswith("NBRELMEM") or ln.startswith("NBSETINT") \
           or ln.startswith("NBVMREL"):
            # keep Mem.db trace lines only for the forged pages
            if not ("600000000000" in ln or "700000000000" in ln):
                continue
        if ln.startswith("NBI4 fake_db") or ln.startswith("NBI4: "):
            continue
        if any(k in ln for k in keep) or bt > 0:
            out.append(ln)
            if "SIMSEGV" in ln:
                bt = 14
            elif bt > 0:
                bt -= 1
        elif "NBSETSTR pMem" in ln and ("600000000000" in ln
                                        or "700000000000" in ln):
            out.append(ln)
        elif ln.startswith("NBVMREL") and ("600000000000" in ln
                                           or "700000000000" in ln):
            out.append(ln)
    return "\n".join(out) + "\n"


def pwn_rows(outdb):
    script = ".dbconfig defensive off\n.dbconfig writable_schema on\nSELECT count(*) FROM pwn;\n"
    r = subprocess.run([CLI, outdb], input=script, text=True,
                       capture_output=True, timeout=30)
    lines = [ln for ln in (r.stdout or "").splitlines()
             if re.fullmatch(r"\d+", ln)]
    return int(lines[-1]) if lines else -1


def run_sim(name, vacdb, outdb, env_extra):
    env = dict(os.environ, NB_DBG="1", NB_REPORT="1", NB_DBTRACE="1")
    env.update(env_extra)
    if os.path.exists(outdb):
        os.remove(outdb)
    r = subprocess.run([SIM, "run", vacdb, outdb], text=True,
                       capture_output=True, env=env, timeout=120)
    raw = (r.stdout or "") + (r.stderr or "")
    flt = filtered(raw)
    open(os.path.join(LOGS, name + ".log"), "w").write(flt)
    return r.returncode, flt


def check_model():
    print("== modele")
    d = model.design(fake_db=0x600000000000, ncol=168)
    T = d["T"]
    ok(int.from_bytes(T[896 + 24:896 + 32], "little") == 0x600000000000
       and int.from_bytes(T[960 + 24:960 + 32], "little") == 0x600000000000,
       "modele controle : aVar[0].db = aVar[1].db = 0x600000000000 (nCol=168)")
    ok(len(d["C"]) == 98 and max(d["C"]) == 133 and len(d["input"]) == 809
       and d["a"] == 4 and d["v0"] == 133,
       "modele controle : C=98 (max 133), poslist 809 o, a=4, v0=133")
    dd = model.design(fake_db=0x700000000000, ncol=168, db1=0x600000000000)
    T = dd["T"]
    ok(int.from_bytes(T[896 + 24:896 + 32], "little") == 0x700000000000
       and int.from_bytes(T[960 + 24:960 + 32], "little") == 0x600000000000,
       "modele double db : aVar[0].db=0x700000000000, aVar[1].db=0x600000000000 "
       "(nCol=168, C=%d maxC=%d a=%d v0=%d)"
       % (len(dd["C"]), max(dd["C"]), dd["a"], dd["v0"]))
    ts = model.tail_stats(0x600000000000)
    ok(ts["ok"] and ts["mn"] == -133 and ts["min_ncol"] == 134
       and ts["dmax"] == 96,
       "modele queue (controle) : mn=-133, min_ncol=134, dmax=96")
    ts = model.tail_stats(0x600000000000, db1=0)
    ok(ts["ok"] and ts["mn"] == -203 and ts["min_ncol"] == 204,
       "modele queue (aVar[1].db=0) : mn=-203, min_ncol=204 (>168)")
    try:
        model.design(fake_db=0x600000000000, ncol=168, db1=0)
        r168 = None
    except ValueError as e:
        r168 = str(e)
    ok(r168 is not None and "nCol>=204" in r168,
       "modele aVar[1].db=0 nCol=168 : rejete (nCol>=204 requis)")
    try:
        model.design(fake_db=0x600000000000, ncol=160, db1=0)
        r160 = None
    except ValueError as e:
        r160 = str(e)
    ok(r160 is not None and "nCol>=204" in r160,
       "modele aVar[1].db=0 nCol=160 : rejete")
    d204 = model.design(fake_db=0x600000000000, ncol=204, db1=0)
    ok(int.from_bytes(d204["T"][960 + 24:960 + 32], "little") == 0,
       "modele aVar[1].db=0 nCol=204 : trame construite (a=%d v0=%d C=%d)"
       % (d204["a"], d204["v0"], len(d204["C"])))
    for nc in (168, 204):
        try:
            model.design(fake_db=0, ncol=nc, db1=0x600000000000)
            r0 = None
        except ValueError as e:
            r0 = str(e)
        ok(r0 is not None and "nCol>=230" in r0,
           "modele aVar[0].db=0 nCol=%d : rejete (nCol>=230 requis)" % nc)
    # random pointer sampling (information, deterministic seed)
    import random
    rnd = random.Random(1)
    tot = 20000

    def sample(genf):
        good = 0
        for _ in range(tot):
            a = genf()
            t = model.tail_stats(a)
            if t["ok"] and t["delta_need"] <= 168 and t["min_ncol"] <= 168:
                good += 1
        return good

    s1 = sample(lambda: 0x600000000000 + rnd.randrange(0, 1 << 32, 16)
                + (rnd.randrange(0, 0x400) << 32))
    s2 = sample(lambda: 0x100000000 + rnd.randrange(0, 1 << 32, 256))
    s3 = sample(lambda: 0x180000000 + rnd.randrange(0, 0x80000000, 0x4000))
    open(os.path.join(LOGS, "random_pointers.txt"), "w").write(
        "echantillon %d par famille : 0x6000.. 16-al = %d ; 0x0000010.. 256-al = %d ; "
        "dsc 0x180000000.. = %d encodable(s) a nCol<=168\n" % (tot, s1, s2, s3))
    ok(s1 == 0 and s2 <= 0.05 * tot and s3 <= 0.01 * tot,
       "modele pointeurs aleatoires (%d/famille) encodables nCol<=168 : "
       "heap 0x6000..=%d, heap 0x10..=%d (%.2f%%), dsc=%d (%.2f%%)"
       % (tot, s1, s2, 100.0 * s2 / tot, s3, 100.0 * s3 / tot))


def check_lab():
    print("== labo (sim_dbg, NB_DBTRACE=1)")
    d_ctrl = os.path.join(RUN, "ctrl.db")
    rc_ = gen.build(d_ctrl, CLI, db_addr=0x600000000000, ncol=168,
                    twice=True, verbose=False)
    d_dual = os.path.join(RUN, "dual.db")
    rd_ = gen.build(d_dual, CLI, db_addr=0x700000000000, ncol=168,
                    twice=True, verbose=False, db1=0x600000000000)
    d_z = os.path.join(RUN, "db1zero.db")
    rz_ = gen.build(d_z, CLI, db_addr=0x600000000000, ncol=204,
                    twice=True, verbose=False, db1=0)
    ok(os.path.exists(d_ctrl + "_vac.db") and os.path.exists(d_dual + "_vac.db")
       and os.path.exists(d_z + "_vac.db"),
       "bases generees : ctrl (nCol=168, db0=db1=0x6000..), dual (db0=0x7000.., "
       "db1=0x6000..), db1zero (nCol=204) ; select ctrl=%d o, dual=%d o"
       % (rc_["select_len"], rd_["select_len"]))

    # ---- e1: control, zero page both
    rc, out = run_sim("e1_ctrl_ro_zero", d_ctrl + "_vac.db",
                      os.path.join(RUN, "e1_out.db"),
                      dict(NB_FAKE_ADDR="0x600000000000"))
    ok(rc == 0 and "NBSETSTR_ILIMIT" in out
       and "db=0x600000000000 iLimit=0" in out,
       "e1 controle : NBSETSTR_ILIMIT aVar[1].db=0x600000000000 iLimit=0 "
       "(lecture db+0x88 = 0)")
    ok("NBERRTOPARSER db=0x600000000000 errCode=18" in out,
       "e1 controle : NBERRTOPARSER db=0x600000000000 errCode=18 (lecture "
       "db+0x158 = 0 -> rc 18, pas d'ecriture)")
    ok("NBOP n=1" in out and "slot=0 op=73" in out and "p4t=0 p5=0 p1=2 p2=1" in out
       and "NBOP n=2" in out and "slot=1 op=86" in out and "p1=1 p2=1" in out,
       "e1 controle : NBOP 73 p1=2 p2=1 puis 86 p1=1 p2=1 (programme forge)")
    ok("NBRELMEM p=0x" in out and "N=2 db=0x600000000000" in out
       and "NBRELMEM_PN db=0x600000000000 pnBytesFreed=(nil)" in out
       and "NBRELMEM_ZERO db=0x600000000000" in out,
       "e1 controle : releaseMemArray N=2, db=aVar[0].db, lecture db+0x338 = 0")
    ok("NBSETINT pMem=0x" in out and "db=0x600000000000" in out
       and "val=1" in out,
       "e1 controle : bind_int (NBSETINT) sur aVar[0] : db non dereference")
    ok("VACUUM main INTO " in out and ": rc=0 extended=0" in out
       and pwn_rows(os.path.join(RUN, "e1_out.db")) == 3,
       "e1 controle : VACUUM rc=0, pwn 3 lignes")

    # ---- e2: control PROT_NONE -> SEGV at +0x88 (SetStr, bind_blob)
    rc, out = run_sim("e2_ctrl_prot_none", d_ctrl + "_vac.db",
                      os.path.join(RUN, "e2_out.db"),
                      dict(NB_FAKE_ADDR="0x600000000000", NB_FAKE_PROT="none"))
    ok(rc == 139 and "SIMSEGV sig=11 addr=0x600000000088" in out
       and "sqlite3_bind_blob" in out and "NBOP " not in out,
       "e2 PROT_NONE : SIGSEGV a 0x600000000088 depuis sqlite3_bind_blob, "
       "avant tout NBOP (1re lecture = aLimit, aVar[1].db)")

    # ---- e3: control fill 0xff -> SEGV write pParse->rc (addr 0x17)
    rc, out = run_sim("e3_ctrl_fill_ff", d_ctrl + "_vac.db",
                      os.path.join(RUN, "e3_out.db"),
                      dict(NB_FAKE_ADDR="0x600000000000", NB_FAKE_PROT="rw",
                           NB_FAKE_FILL="0xff"))
    ok(rc == 139 and "iLimit=-1" in out
       and "NBERRTOPARSER db=0x600000000000 errCode=18" in out
       and "SIMSEGV sig=11 addr=0x17" in out and "NBOP " not in out,
       "e3 page 0xff : aLimit=-1 -> TOOBIG -> pParse=0xffff.. -> ECriture "
       "pParse->rc (+0x18) -> SIGSEGV a 0x17 (avant NBOP)")

    # ---- e4: control fill 0x01 -> works, pnBytesFreed nonzero, no pParse
    rc, out = run_sim("e4_ctrl_fill_01", d_ctrl + "_vac.db",
                      os.path.join(RUN, "e4_out.db"),
                      dict(NB_FAKE_ADDR="0x600000000000", NB_FAKE_PROT="rw",
                           NB_FAKE_FILL="0x01"))
    ok(rc == 0 and "iLimit=16843009" in out and "NBERRTOPARSER" not in out
       and "NBOP n=1" in out and "slot=0 op=73" in out
       and "NBOP n=2" in out and "slot=1 op=86" in out,
       "e4 page 0x01 : aLimit=16843009 >= nTerm, pas de lecture pParse, "
       "NBOP 73/86 executes")
    ok("NBRELMEM_PN db=0x600000000000 pnBytesFreed=0x101010101010101" in out
       and "NBRELMEM_SET db=0x600000000000" in out
       and "VACUUM main INTO " in out and ": rc=0 extended=0" in out
       and pwn_rows(os.path.join(RUN, "e4_out.db")) == 3,
       "e4 page 0x01 : pnBytesFreed non nul -> branche SET (boucle szMalloc "
       "seul), VACUUM rc=0, pwn 3")

    # ---- e5: dual, aVar[0].db PROT_NONE, aVar[1].db zero
    rc, out = run_sim("e5_dual_db0_none", d_dual + "_vac.db",
                      os.path.join(RUN, "e5_out.db"),
                      dict(NB_FAKE_ADDR="0x700000000000", NB_FAKE_PROT="none",
                           NB_FAKE_ADDR1="0x600000000000"))
    ok("NBOP n=1" in out and "slot=0 op=73" in out and "NBOP n=2" in out
       and "slot=1 op=86" in out,
       "e5 dual : NBOP 73/86 executes (aVar[1].db=0x6000.. lue, aVar[0].db "
       "non lue avant la finalisation)")
    ok(rc == 139 and "NBRELMEM p=0x" in out and "N=2 db=0x700000000000" in out
       and "SIMSEGV sig=11 addr=0x700000000318" in out
       and "sqlite3_finalize" in out and "NBRELMEM_PN db=0x700000000000" not in out,
       "e5 dual : releaseMemArray (sqlite3_finalize) db=aVar[0].db="
       "0x700000000000 -> SIGSEGV a 0x700000000318 (offset 0x318 = "
       "pnBytesFreed du binaire labo) : aVar[0].db n'est lue qu'ici")

    # ---- e6: dual, aVar[0].db zero, aVar[1].db PROT_NONE
    rc, out = run_sim("e6_dual_db1_none", d_dual + "_vac.db",
                      os.path.join(RUN, "e6_out.db"),
                      dict(NB_FAKE_ADDR="0x700000000000",
                           NB_FAKE_ADDR1="0x600000000000",
                           NB_FAKE_PROT1="none"))
    ok(rc == 139 and "SIMSEGV sig=11 addr=0x600000000088" in out
       and "sqlite3_bind_blob" in out and "NBOP " not in out,
       "e6 dual : aVar[1].db PROT_NONE -> SIGSEGV a 0x600000000088 "
       "(aLimit) ; aVar[0].db (0x7000.. lisible) n'est pas lue a +0x88")

    # ---- e7: dual fill 0x01 both
    rc, out = run_sim("e7_dual_fill_01", d_dual + "_vac.db",
                      os.path.join(RUN, "e7_out.db"),
                      dict(NB_FAKE_ADDR="0x700000000000", NB_FAKE_FILL="0x01",
                           NB_FAKE_ADDR1="0x600000000000",
                           NB_FAKE_FILL1="0x01"))
    ok(rc == 0 and "iLimit=16843009" in out and "NBERRTOPARSER" not in out
       and "NBOP n=1" in out and "NBOP n=2" in out
       and "NBRELMEM_PN db=0x700000000000 pnBytesFreed=0x101010101010101" in out
       and "NBRELMEM_SET db=0x700000000000" in out
       and "VACUUM main INTO " in out and ": rc=0 extended=0" in out
       and pwn_rows(os.path.join(RUN, "e7_out.db")) == 3,
       "e7 dual fill 0x01 : pages non nulles -> NBOP 73/86, "
       "pnBytesFreed=0x0101.. (SET), VACUUM rc=0, pwn 3")

    # ---- e8: dual db0 zero (pn=0), db1 fill 0x01 (aLimit big)
    rc, out = run_sim("e8_dual_mix", d_dual + "_vac.db",
                      os.path.join(RUN, "e8_out.db"),
                      dict(NB_FAKE_ADDR="0x700000000000",
                           NB_FAKE_ADDR1="0x600000000000",
                           NB_FAKE_FILL1="0x01"))
    ok(rc == 0 and "iLimit=16843009" in out and "NBERRTOPARSER" not in out
       and "NBOP n=1" in out and "NBOP n=2" in out
       and "NBRELMEM_PN db=0x700000000000 pnBytesFreed=(nil)" in out
       and "NBRELMEM_ZERO db=0x700000000000" in out
       and "VACUUM main INTO " in out and ": rc=0 extended=0" in out
       and pwn_rows(os.path.join(RUN, "e8_out.db")) == 3,
       "e8 dual mix : db0 zero (pn=0 -> ZERO), db1 0x01 (aLimit grand, pas de "
       "pParse) -> NBOP 73/86, VACUUM rc=0, pwn 3")

    # ---- e9: dual db0 zero, db1 fill 0xff -> pParse write crash
    rc, out = run_sim("e9_dual_db1_ff", d_dual + "_vac.db",
                      os.path.join(RUN, "e9_out.db"),
                      dict(NB_FAKE_ADDR="0x700000000000",
                           NB_FAKE_ADDR1="0x600000000000",
                           NB_FAKE_FILL1="0xff"))
    ok(rc == 139 and "iLimit=-1" in out
       and "NBERRTOPARSER db=0x600000000000 errCode=18" in out
       and "SIMSEGV sig=11 addr=0x17" in out and "NBOP " not in out,
       "e9 dual : aLimit=-1 (db1 0xff) -> TOOBIG -> pParse=0xffff.. -> "
       "ecriture pParse->rc -> SIGSEGV a 0x17")

    # ---- e10: db1=0 frame at nCol=204 -> no adjacency, no NBOP
    rc, out = run_sim("e10_db1zero_204", d_z + "_vac.db",
                      os.path.join(RUN, "e10_out.db"),
                      dict(NB_FAKE_ADDR="0x600000000000"))
    ok(rc == 0 and "NBOP " not in out and "state=fresh" in out
       and "VACUUM main INTO " in out and ": rc=0 extended=0" in out
       and pwn_rows(os.path.join(RUN, "e10_out.db")) == 3,
       "e10 aVar[1].db=0 nCol=204 : XZREPORT next=fresh, aucun NBOP, "
       "VACUUM rc=0, pwn 3 (trame valide mais l'aOp n'est pas voisin)")


def check_static():
    print("== statique 27.3")
    r = subprocess.run([sys.executable, os.path.join(TOOLS, "check_static.py")],
                       text=True, capture_output=True, timeout=240)
    out = (r.stdout or "") + (r.stderr or "")
    open(os.path.join(LOGS, "static_check.txt"), "w").write(out)
    for ln in out.splitlines():
        if ln.startswith("FAIL"):
            ok(False, "statique : " + ln)
    ok(r.returncode == 0 and "== STATIC ALL OK" in out,
       "statique 27.3 : 25 instructions verifiees (SetStr +0x88, TOOBIG "
       "pParse +0x158 ecrit +0x18/+0x34, releaseMemArray +0x338, nVar==0 "
       "saute, aVar stride 0x40)")


def main():
    check_static()
    check_model()
    check_lab()
    print()
    if fails:
        print("== %d FAIL" % fails)
        return 1
    print("== ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
