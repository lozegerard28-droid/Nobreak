#!/usr/bin/env python3
"""binary_check.py <hex_P> [--vacuum] [--work DIR]

Encode P (octets a deborder, suite de varints FTS3 >= 2), construit la racine
et une base/SQL, execute sqlite3_trace_asan (3.54.0 instrumente, ASan) et
verifie : [C] colcopy (n, src=aTmp+3, hex=S), WRITE of size |S|, et k = premier
octet hors bornes (selon l'arrondi ASan).
"""
import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from encode import encode_target, V0_EVEN, V0_ODD  # noqa: E402
from genroot import build_root, sql_mem, sql_vacuum  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hexP")
    ap.add_argument("--vacuum", action="store_true")
    ap.add_argument("--work", default="/tmp/bug49-codec")
    ap.add_argument("--target", action="store_true", help="hexP est la cible T (au debut du voisin)")
    a = ap.parse_args()
    P = bytes.fromhex(a.hexP)
    if a.target:
        r = encode_target(P)
        FILLER_LEN = r["m"]
    else:
        from encode import encode_stream, V0_EVEN
        r = encode_stream(b"\x41" * 21 + P, V0_EVEN)
        FILLER_LEN = 21
    assert r["ok"], r.get("why")
    S = r["S"]
    root = build_root(r["d1"], r["d2"])
    W = a.work
    os.makedirs(W, exist_ok=True)
    tag = "vac" if a.vacuum else "mem"
    sqlp = os.path.join(W, "bin_%s.sql" % tag)
    open(sqlp, "w").write(sql_vacuum(root) if a.vacuum else sql_mem(root))
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1")
    if a.vacuum:
        db = os.path.join(W, "bin_vac.db")
        outp = os.path.join(W, "bin_vac_out.db")
        for f in (db, outp, outp + "-journal"):
            if os.path.exists(f):
                os.remove(f)
        plain = os.path.join(W, "sqlite3_plain")
        subprocess.run([plain, db], stdin=open(sqlp, "rb"), stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=60)
        assert os.path.exists(db)
        cmd = [os.path.join(W, "sqlite3_trace_asan"), "file:%s?mode=ro" % db,
               "PRAGMA trusted_schema=ON; VACUUM main INTO '%s';" % outp]
        pr = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=120)
    else:
        pr = subprocess.run([os.path.join(W, "sqlite3_trace_asan"), sqlp], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    err = pr.stderr.decode("utf-8", "replace")
    rc = pr.returncode
    print("rc=%d  S=%d o  P=%d o  nDoclistA=%d  R=%d" % (rc, len(S), len(P), r["nDoclistA"], r["R"]))
    m = re.search(r"\[C\] colcopy n=(\d+) src=(\S+) dst=(\S+) hex=([0-9a-f]*)", err)
    ok = True
    if not m:
        print("FAIL: pas de ligne [C] colcopy")
        ok = False
    else:
        n = int(m.group(1))
        hx = m.group(4)
        want_prefix = S[: min(len(S), 128)].hex()
        print("colcopy n=%d (attendu %d)  hex_prefix_ok=%s" % (n, len(S), hx == want_prefix))
        ok &= (n == len(S) and hx == want_prefix)
        # dst - pList = |S| + 5
        p = re.search(r"nearTrim IN .*pList=(\S+) nList=(\d+) paPoslist=\S+ pnToken=1 nt=1\n(?:.*\n)*?\[P\] PM in tok=11 sl=0 ex=0 pStart=\S+ p1=\S+ p2=(\S+)",
                      err)
        mp = re.findall(r"\[E\] nearTrim IN .*pList=(\S+) nList=(\d+)", err)
        dst = int(m.group(3), 16)
        base = int(mp[-1][0], 16) - 1 if mp else None
        want_dst_minus_plist = r["dst"] - 1
        print("pList(trim2)=%s  dst-pList=%s (attendu %d)" % (mp[-1][0] if mp else "?", (dst - int(mp[-1][0], 16)) if mp else "?", want_dst_minus_plist))
        ok &= bool(mp) and (dst - int(mp[-1][0], 16) == want_dst_minus_plist)
    mw = re.search(r"WRITE of size (\d+) at (0x[0-9a-f]+)", err)
    mreg = re.search(r"(\d+) bytes after (\d+)-byte region \[(0x[0-9a-f]+),(0x[0-9a-f]+)\)|0 bytes after (\d+)-byte region \[(0x[0-9a-f]+),(0x[0-9a-f]+)\)", err)
    if not mw:
        print("FAIL: pas de rapport ASan WRITE")
        ok = False
    else:
        wsz = int(mw.group(1))
        waddr = int(mw.group(2), 16)
        print("ASan WRITE of size %d at 0x%x" % (wsz, waddr))
        ok &= (wsz == len(S))
        mreg2 = re.search(r"0 bytes after (\d+)-byte region \[(0x[0-9a-f]+),(0x[0-9a-f]+)\)", err)
        if mreg2:
            rsize = int(mreg2.group(1))
            rend = int(mreg2.group(3), 16)
            rstart = int(mreg2.group(2), 16)
            print("region [0x%x,0x%x) size=%d ; end-dst=%d (premier octet hors bornes = S[%d]) ; P correspond a S[%d:]"
                  % (rstart, rend, rsize, rend - dst, rend - dst, FILLER_LEN))
        for pat in ("fts3ColumnlistCopy", "fts3PoslistMerge", "fts3EvalNearTrim"):
            ok &= pat in err
        if a.vacuum:
            for pat in ("execSql", "sqlite3RunVacuum"):
                if pat not in err:
                    print("note: %s absent de la pile" % pat)
                    ok = False
    print("RESULT:", "OK" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
