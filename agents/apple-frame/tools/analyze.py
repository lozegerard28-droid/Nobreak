#!/usr/bin/env python3
"""analyze.py - full replay of the apple-frame lab (Apple 27.3 Vdbe geometry
emulated on SQLite 3.53.0, XZone simulated, Linux x86_64).

 1. model checks: Apple frame S=2048 (T[0..1023] over the 1024-byte aOp
    block: slots, apCsr at 872..895, aVar[0] at 896..959, aVar[1] at
    960..1023; Mem 64), varint walk, colset, exact callback simulation;
 2. source controls: 3.53.0 opcode numbers 73/86/72, no smimask; 3.54.0
    numbers 72/85/71 and smimask present;
 3. expmask probe (exptest353 / exptest354): exact pIdxSelect SQL prepared
    PERSISTENT -> 3.53.0 expmask=0 (no reprepare), 3.54.0 expmask=1 (RSI);
 4. 4 lab cases (gen.py + sim_ap, READONLY VACUUM INTO, simulated XZone):
      int2  : Integer p1=2 ; ResultRow ; Halt      exp val=2 iPg=1 pwn=3
      int4  : Integer p1=4 ; ResultRow ; Halt      exp val=4 iPg=2 pwn=2
      halt  : Halt p1=0 (slot 0)                   exp rc=101 pwn=3
      naive : int2 with aVar[0] all-zero (control; on 3.53 expmask=0 so
              the forged aVar is not needed to avoid a reprepare)
    checks: pIdxSelect NBREADY geometry (aVar_off=0x380, apCsr_off=0x368,
    nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3 sizeofMem=64), exactly one
    overflow into the live req=1000 aOp block, NBOP from that block, no
    NBEXP, VACUUM rc=0, pwn row count;
 5. 3.55.0 control: the same trapped DB is rejected ("corruption in table").
Exit 0 if all checks pass.  Usage: python3 tools/analyze.py
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
W = os.environ.get("WORK", "/tmp/apple-frame")
SQ = os.environ.get("NB_SQ", "/tmp/nb-sq")
RUN = os.path.join(W, "run")
LOGS = os.path.join(HERE, "logs")
SIM = os.path.join(W, "sim_ap")
CLI = os.path.join(W, "sq353")
CLI5 = os.path.join(W, "sq355")
sys.path.insert(0, TOOLS)
import apple_model  # noqa: E402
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
    return "\n".join(ln for ln in text.splitlines()
                     if not ln.startswith("[T4] cb ")) + "\n"


def run_sim(tag, dbfile, outdb):
    env = dict(os.environ, NB_DBG="1", NB_REPORT="1")
    r = subprocess.run([SIM, "run", dbfile, outdb], text=True,
                       capture_output=True, env=env, timeout=120)
    out = (r.stdout or "") + (r.stderr or "")
    open(os.path.join(LOGS, tag + "_sim.txt"), "w").write(filtered(out))
    return r.returncode, out


def pwn_rows(outdb):
    script = ".dbconfig defensive off\n.dbconfig writable_schema on\nSELECT count(*) FROM pwn;\n"
    r = subprocess.run([CLI, outdb], input=script, text=True,
                       capture_output=True, timeout=30)
    lines = [ln for ln in (r.stdout or "").splitlines() if re.fullmatch(r"\d+", ln)]
    return int(lines[-1]) if lines else -1


def check_source_controls():
    c3 = open(os.path.join(SQ, "sqlite-amalgamation-3530000", "sqlite3.c"),
              encoding="utf-8", errors="replace").read()
    c4 = open(os.path.join(SQ, "sqlite-amalgamation-3540000", "sqlite3.c"),
              encoding="utf-8", errors="replace").read()
    def opnum(c, name):
        m = re.search(r"#define %s\s+(\d+)" % name, c)
        return int(m.group(1)) if m else -1
    ok(opnum(c3, "OP_Integer") == 73 and opnum(c3, "OP_ResultRow") == 86
       and opnum(c3, "OP_Halt") == 72,
       "source 3.53.0 : OP_Integer=73, OP_ResultRow=86, OP_Halt=72")
    ok(opnum(c4, "OP_Integer") == 72 and opnum(c4, "OP_ResultRow") == 85
       and opnum(c4, "OP_Halt") == 71,
       "source 3.54.0 (oct.) : OP_Integer=72, OP_ResultRow=85, OP_Halt=71")
    ok("smimask" not in c3, "source 3.53.0 : pas de champ smimask")
    ok("smimask" in c4, "source 3.54.0 (oct.) : champ smimask present (RSI)")
    c5 = open(os.path.join(SQ, "sqlite-amalgamation-3550000", "sqlite3.c"),
              encoding="utf-8", errors="replace").read(2000000)
    ok("#define OP_Integer" in c5, "source 3.55.0 telechargee (controle)")


def check_exptest():
    for ver, expmask, exp_bind, exp_step, expmask_reset in (
            ("353", "0", "0", "100", "0"),
            ("354", "0x1", "1", "100", "0x1")):
        exe = os.path.join(W, "exptest" + ver)
        r = subprocess.run([exe], text=True, capture_output=True, timeout=60)
        out = (r.stdout or "") + (r.stderr or "")
        open(os.path.join(LOGS, "exptest" + ver + ".txt"), "w").write(out)
        ok(r.returncode == 0 and out.count("EXPTEST prepare rc=0") == 1,
           "exptest%s : prepare PERSISTENT OK" % ver)
        ok(re.search(r"EXPTEST prepare rc=0 flags=0x5 expmask=%s nOp=18 nVar=2 nMem=7 nCursor=3"
                     % expmask, out) is not None,
           "exptest%s : expmask=%s nOp=18 nVar=2 nMem=7 nCursor=3" % (ver, expmask))
        ok(re.search(r"EXPTEST bind1 expired=%s" % exp_bind, out) is not None,
           "exptest%s : bind1 expired=%s" % (ver, exp_bind))
        ok("EXPTEST step1 rc=100 col=7" in out,
           "exptest%s : step1 rc=100 col=7" % ver)
        ok(re.search(r"EXPTEST reset expmask=%s expired=0" % expmask_reset, out) is not None,
           "exptest%s : apres reset expmask=%s expired=0" % (ver, expmask_reset))
        ok("EXPTEST bind2same expired=0" in out and "EXPTEST step2 rc=100 col=7" in out,
           "exptest%s : rebind meme valeur expired=0, step2 rc=100 col=7" % ver)


def check_model():
    for tag, kw, exp_p1, exp_op0, exp_rows in (
            ("int2", dict(p1_val=2), 2, 73, 3),
            ("int4", dict(p1_val=4), 4, 73, 2),
            ("halt", dict(mode="halt"), 0, 72, 3),
            ("naive", dict(p1_val=2, naive=True), 2, 73, 3)):
        d = apple_model.design(**kw)
        S = d["S"]
        T = d["T"]
        C = d["C"]
        ok(len(S) == 2048 and len(T) == 1024 and len(d["P"]) == 1024
           and len(d["A"]) == 120 and len(d["B"]) == 752 and len(d["Cb"]) == 152,
           "modele %s : S=2048 (P 1024 + T 1024), A 120, B 752, C 152" % tag)
        ok(len(d["input"]) == 809 and len(C) <= 120 and max(C) < 160
           and 1 not in C and min(d["ws"]) >= 0 and candidate_ok(d, S),
           "modele %s : poslist 809 o, C=%d (max %d), 1 hors C, simulation==S"
           % (tag, len(C), max(C)))
        if tag == "halt":
            ok(T[0] == 72 and T[40] == 0x02 and T[41] == 0x02,
               "modele halt : slot 0 = Halt(72), slots 1..2 = 0x02 (p4type=2)")
        else:
            ok(T[0] == exp_op0 and T[40] == 86 and T[80] == 72,
               "modele %s : slots 0/1/2 = Integer(73), ResultRow(86), Halt(72)" % tag)
        ok(T[872:896] == b"\x00" * 24, "modele %s : apCsr[0..2] a T[872..895] = 0" % tag)
        m0 = T[896:960]
        m1 = T[960:1024]
        u0 = int.from_bytes(m0[0:8], "little")
        fl0 = int.from_bytes(m0[20:22], "little")
        d0 = int.from_bytes(m0[24:32], "little")
        sz0 = int.from_bytes(m0[32:36], "little")
        ok(d0 == 0x600000000000 and sz0 == 0
           and int.from_bytes(m0[40:48], "little") == 0
           and int.from_bytes(m0[48:56], "little") == 0
           and m0[56:64] == b"\x00" * 8,
           "modele %s : aVar[0] (Mem 64) db=0x600000000000 szMalloc=0 zMalloc=0 xDel=0 queue=0" % tag)
        if kw.get("naive"):
            ok(u0 == 0 and fl0 == 0, "modele naive : aVar[0] = {u.i=0, flags=0}")
        else:
            ok(u0 == 1 and fl0 == 0x0004, "modele %s : aVar[0] = {u.i=1 (segid), flags=MEM_Int}" % tag)
        ok(int.from_bytes(m1[20:22], "little") == 0
           and int.from_bytes(m1[24:32], "little") == 0x600000000000,
           "modele %s : aVar[1] flags=0, db=0x600000000000" % tag)
        # freeP4 safety on the 18 real opcode slots (nOp=18)
        p4t = [int.from_bytes(T[i * 40 + 1:i * 40 + 2], "little", signed=True) for i in range(18)]
        ok(min(p4t) > -7 and all(p4t[i] == -1 for i in range(3, 18)),
           "modele %s : p4type slots 3..17 = -1 (P4_STATIC), min=%d > -7 (freeP4 non appele)"
           % (tag, min(p4t)))


def candidate_ok(d, S):
    out, _, _ = apple_model.simulate(d["input"], set(d["C"]))
    return out == S


def check_case(tag, kwargs, exp_val, exp_rc, exp_rows, exp_p1, exp_op0,
               nbexp=0):
    db = os.path.join(RUN, tag + ".db")
    gb = dict(kwargs)
    if "p1_val" in gb:
        gb["p1"] = gb.pop("p1_val")
    resc = gen.build(db, CLI, twice=True, verbose=False, **gb)
    d = resc["design"]
    ok(os.path.exists(db + "_vac.db"), "%s : base + base piegee _vac.db" % tag)
    rc, out = run_sim(tag, db + "_vac.db", os.path.join(RUN, "out_" + tag + ".db"))
    # pIdxSelect NBREADY geometry (Apple): aVar_off 0x380, apCsr_off 0x368
    m = re.search(r"NBREADY .*aVar_off=0x380 apCsr_off=0x368 nOp=18 nOpAlloc=25 "
                  r"nMem=7 nVar=2 nCursor=3 sizeofMem=64 sizeofOp=40", out)
    ok(m is not None, "%s : pIdxSelect NBREADY : aVar=aOp+0x380, apCsr=aOp+0x368, "
       "nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3, Mem=64, Op=40" % tag)
    # exactly one overflow, 1024 bytes into the live req=1000 aOp block
    ok(out.count("XZOVERFLOW rowid=1") == 1,
       "%s : un seul XZOVERFLOW (le 2e MATCH sans colset ne deborde pas)" % tag)
    m = re.search(r"XZOVERFLOW rowid=1 out\.p=(0x[0-9a-f]+) out\.n=1024 nSpace=1024 block=1024 "
                  r".*?len=1024 write_end=2048 beyond_block=1024 src_head=([0-9a-f]+)"
                  r".*?XZREPORT tag=overflow ptr=\1 .*?block_end=(0x[0-9a-f]+)"
                  r".*?XZREPORT next seq=\d+ alive=1 ptr=(0x[0-9a-f]+) req=1000 block=1024 "
                  r".*?head=([0-9a-f]+)", out, re.S)
    dhex = d["S"][1024:1056].hex()
    ok(m is not None, "%s : XZOVERFLOW 1024 o, voisin vivant req=1000 block=1024" % tag)
    if m:
        outp = int(m.group(1), 16)
        src_head = m.group(2)
        block_end = int(m.group(3), 16)
        nextp = int(m.group(4), 16)
        head = m.group(5)
        ok(block_end == outp + 1024 and nextp == block_end,
           "%s : voisin = out.p+1024 (aOp du pIdxSelect)" % tag)
        ok(src_head == dhex and head == dhex,
           "%s : tete du voisin == S[1024:1056] (slot 0 forge)" % tag)
    else:
        nextp = 0
    # no reprepare, no error, VACUUM rc=0
    ok(out.count("NBEXP ") == nbexp,
       "%s : NBEXP=%d (aucun reprepare : expmask=0 sur Apple/3.53)" % (tag, nbexp))
    pre = re.findall(r"NBSEEK pre .*?expmask=([0-9a-f]+) expired=(\d+)", out)
    ok(len(pre) == 2 and all(x == ("0", "0") for x in pre),
       "%s : 2 NBSEEK pre avec expmask=0 expired=0" % tag)
    posts = re.findall(r"NBSEEK post p=0x[0-9a-f]+ vdbe=0x[0-9a-f]+ rc=(-?\d+) val=(-?\d+) "
                       r"iPg=(-?\d+) bDlidx=(\d+)", out)
    posts = [tuple(int(x) for x in p) for p in posts]
    ok(len(posts) == 2 and posts[0] == (100, 2, 1, 0),
       "%s : 1er seek normal rc=100 val=2 iPg=1" % tag)
    if len(posts) == 2:
        o = posts[1]
        if exp_rc == 100:
            ok(o == (100, exp_val, exp_val >> 1, exp_val & 1),
               "%s : 2e seek rc=100 val=%d iPg=%d (valeur choisie par la trame)" % (tag, exp_val, exp_val >> 1))
        else:
            ok(o[:3] == (101, -1, 1),
               "%s : 2e seek rc=101 val=-1 iPg=1 (SQLITE_DONE via OP_Halt)" % tag)
    nbo = re.findall(r"NBOP n=\d+ aOp=(0x[0-9a-f]+) slot=(\d+) op=(\d+) p4t=(-?\d+) "
                     r"p5=(\d+) p1=(-?\d+) p2=(-?\d+) p3=(-?\d+)", out)
    ok(len(nbo) >= (1 if exp_op0 == 72 else 2)
       and nextp != 0 and all(int(x[0], 16) == nextp for x in nbo),
       "%s : NBOP : opcodes executes depuis le bloc aOp ecrase" % tag)
    if nbo:
        if exp_op0 == 72:
            ok(nbo[0][1] == "0" and nbo[0][2] == "72" and int(nbo[0][5]) == 0
               and int(nbo[0][6]) == 0,
               "%s : slot 0 = Halt(72) p1=0 p2=0" % tag)
        else:
            ok(nbo[0][1] == "0" and nbo[0][2] == "73" and int(nbo[0][5]) == exp_p1
               and int(nbo[0][6]) == 1 and nbo[0][3] == "0",
               "%s : slot 0 = OP_Integer(73) p1=%d p2=1 p4type=0" % (tag, exp_p1))
            if len(nbo) >= 2:
                ok(nbo[1][1] == "1" and nbo[1][2] == "86" and int(nbo[1][5]) == 1
                   and int(nbo[1][6]) == 1 and nbo[1][3] == "0",
                   "%s : slot 1 = OP_ResultRow(86) p1=1 p2=1 p4type=0" % tag)
    ok(rc == 0 and "SIMSEGV" not in out and "NBSAVEPOINT" not in out,
       "%s : sim_ap rc=0, aucun SIGSEGV, aucun NBSAVEPOINT" % tag)
    ok(re.search(r"VACUUM main INTO .*: rc=0 extended=0", out) is not None,
       "%s : VACUUM main INTO rc=0" % tag)
    ok(re.search(r"NBCLEAR .*aVar0db=0x600000000000.*nOp=18 nOpAlloc=25 nVar=2 nMem=7", out)
       is not None,
       "%s : finalisation du pIdxSelect : aVar[0].db=0x600000000000, pas de crash" % tag)
    rows = pwn_rows(os.path.join(RUN, "out_" + tag + ".db"))
    ok(rows == exp_rows,
       "%s : table pwn de la base compactee = %d ligne(s) (attendu %d)"
       % (tag, rows, exp_rows))


def check_control355():
    vac = os.path.join(RUN, "int2.db_vac.db")
    outdb = os.path.join(RUN, "out355.db")
    if os.path.exists(outdb):
        os.remove(outdb)
    r = subprocess.run([CLI5, vac, "VACUUM main INTO '%s';" % outdb],
                       text=True, capture_output=True, timeout=60)
    txt = (r.stdout or "") + (r.stderr or "")
    ok("corruption in table" in txt and r.returncode != 0,
       "controle 3.55.0 : VACUUM rejete (%s, rc=%d)"
       % (txt.strip().splitlines()[-1] if txt.strip() else "(vide)", r.returncode))


def main():
    check_source_controls()
    check_exptest()
    check_model()
    check_case("int2", dict(p1_val=2), 2, 100, 3, 2, 73)
    check_case("int4", dict(p1_val=4), 4, 100, 2, 4, 73)
    check_case("halt", dict(mode="halt"), None, 101, 3, 0, 72)
    check_case("naive", dict(p1_val=2, naive=True), 2, 100, 3, 2, 73)
    check_control355()
    print()
    if fails:
        print("== %d FAIL" % fails)
        return 1
    print("== ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
