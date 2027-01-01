#!/usr/bin/env python3
"""checks.py - verify the xzone-geo lab logs (wave 33).

Reads logs/lab_<variant>.txt, logs/freevt_<variant>.txt, logs/bt_base.txt.
Checks:
  * every VACUUM variant: same order CONCAT80 < RESETALL < XDISCONNECT <
    FREEVTAB < CONFIGFREE < VACUUM end rc=0; no attacker allocation after
    RESETALL; VACUUM INTO + second-connection open rc=0;
  * first class-80 allocation after the VACUUM (n=72): reclaims the vtab
    block in base / zerooff / mag32 / mag256 / mag512; does NOT in fifo /
    mag1 / mag8 (the vtab block is recycled later by an internal allocation);
  * freevt: DROP TABLE ft -> concat(X'79') reuses the block (reuse=1);
  * bt_base: the free(vtab) is the last free before VACUUM end, and the next
    n=72 allocation stack is sqlite3MallocZero <- sqlite3BtreeOpen <-
    openDatabase <- sqlite3_open_v2.
Exit 0 if all checks pass.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(HERE, "logs")
SIM = os.environ.get("SIM_XG", "/tmp/xzone-geo/work/sim_xg")
fails = 0


def ok(cond, msg):
    global fails
    print(("ok   " + msg) if cond else ("FAIL " + msg))
    if not cond:
        fails += 1


def read(name):
    return open(os.path.join(LOGS, name), encoding="utf-8", errors="replace").read()


VARIANTS = ["base", "fifo", "zerooff", "mag1", "mag8", "mag32", "mag256", "mag512"]
REUSE = {"base": True, "fifo": False, "zerooff": True, "mag1": False,
         "mag8": False, "mag32": True, "mag256": True, "mag512": True}


def class80_after_vacuum(s):
    idx = s.index("FC VACUUM end")
    tail = s[idx:]
    blocks = []
    for n, p in re.findall(r"FC POSTMALLOC n=(\d+) p=(0x[0-9a-f]+)", tail):
        n = int(n)
        if 65 <= n <= 80:
            blocks.append((n, p))
    return blocks


def check_variants():
    for v in VARIANTS:
        s = read("lab_%s.txt" % v)
        m = re.search(r"FC FREEVTAB pTab=(0x[0-9a-f]+)", s)
        ok(m is not None, "[%s] FC FREEVTAB present" % v)
        if not m:
            continue
        vt = m.group(1)
        ok(s.count("FC CONCAT80") == 1, "[%s] un seul CONCAT80 (SQL attaquant)" % v)
        i_c = s.find("FC CONCAT80")
        i_r = s.find("FC RESETALL")
        i_f = s.find("FC FREEVTAB")
        i_x = s.rfind("FC XDISCONNECT", 0, i_f)
        i_g = s.find("FC CONFIGFREE")
        i_e = s.find("FC VACUUM end rc=0")
        ok(0 <= i_c < i_r < i_x < i_f < i_g < i_e,
           "[%s] ordre CONCAT80 < RESETALL < XDISCONNECT < FREEVTAB < "
           "CONFIGFREE < VACUUM end rc=0" % v)
        ok("FC CONCAT80" not in s[i_r:] and "FC CONCAT80" not in s[i_f:],
           "[%s] aucune allocation SQL attaquant apres RESETALL/free(vtab)" % v)
        ok("FC SIM outprag open rc=0" in s and "FC SIM outprag close rc=0" in s,
           "[%s] 2e connexion Apple (open_v2 + PRAGMA) rc=0" % v)
        blocks = class80_after_vacuum(s)
        ok(len(blocks) >= 1 and blocks[0][0] == 72,
           "[%s] 1re allocation classe 80 apres VACUUM : n=72 (Btree)" % v)
        got = bool(blocks) and blocks[0][1] == vt
        ok(got == REUSE[v],
           "[%s] bloc du vtab %s par n=72 (attendu %s)"
           % (v, "repris" if got else "NON repris",
              "repris" if REUSE[v] else "non repris"))
        if not REUSE[v]:
            later = any(p == vt for _, p in blocks[1:])
            ok(later, "[%s] bloc du vtab recycle plus tard par une allocation "
               "interne (POSTMALLOC)" % v)


def check_freevt():
    for v in ("base", "mag8", "zerooff"):
        s = read("freevt_%s.txt" % v)
        m = re.search(r"FC SIM freevt leak_vtab=(0x[0-9a-f]+)", s)
        ok(m is not None, "[freevt %s] fuite vtab (bytecode)" % v)
        if not m:
            continue
        vt = m.group(1)
        ok(("FC FREEVTAB pTab=%s" % vt) in s, "[freevt %s] FREEVTAB = %s" % (v, vt))
        ok("after_drop known=1 req=72 block=80 alive=0" in s,
           "[freevt %s] DROP TABLE ft libere le bloc classe 80 (72 o)" % v)
        ok(("FC CONCAT80 z=%s n=79" % vt) in s,
           "[freevt %s] concat(X'79') reprend exactement le bloc" % v)
        ok("after_concat known=1 req=80 block=80 alive=1 reuse=1" in s,
           "[freevt %s] reuse=1, contenu choisi" % v)


def check_bt():
    s = read("bt_base.txt")
    vt = re.search(r"FC FREEVTAB pTab=(0x[0-9a-f]+)", s).group(1)
    i_g = s.index("FC CONFIGFREE")
    i_e = s.index("FC VACUUM end rc=0")
    seg = s[i_g:i_e]
    frees = re.findall(r"XZALLOC seq=\d+ op=F ptr=(0x[0-9a-f]+) binblk=(\d+) "
                       r"zone=\w+ chunk=\d+ bidx=\d+ req=(\d+) block=(\d+)", seg)
    ok(len(frees) >= 1 and frees[-1][0] == vt and frees[-1][2] == "72"
       and frees[-1][3] == "80",
       "[bt] free(vtab) = dernier free avant VACUUM end (req=72, bloc 80)")
    tail = s[s.index("FC VACUUM end rc=0"):]
    m = re.search(r"XZALLOC seq=\d+ op=M ptr=%s binblk=80 zone=tiny chunk=\d+ "
                  r"bidx=\d+ req=72 block=80 alive=1 bt=([0-9a-fx,]+)" % vt, tail)
    ok(m is not None, "[bt] 1re allocation req=72 apres VACUUM = bloc du vtab")
    if m:
        addrs = [a for a in m.group(1).split(",") if a.startswith("0x")]
        out = subprocess.run(["addr2line", "-f", "-C", "-e", SIM] + addrs,
                             text=True, capture_output=True).stdout
        syms = set(out.splitlines()[0::2])
        ok("sqlite3MallocZero" in syms and "sqlite3BtreeOpen" in syms and
           "sqlite3_open_v2" in syms,
           "[bt] pile du n=72 : sqlite3MallocZero <- sqlite3BtreeOpen <- "
           "openDatabase <- sqlite3_open_v2 (symboles: %s)" %
           ",".join(sorted(s for s in syms if s.startswith("sqlite3") or s == "openDatabase")))


check_variants()
check_freevt()
check_bt()
print()
if fails:
    print("== %d FAIL" % fails)
    sys.exit(1)
print("== ALL OK")
