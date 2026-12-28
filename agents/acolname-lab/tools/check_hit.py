#!/usr/bin/env python3
"""check_hit.py - rejoue les cas aColName dans le harnais XZone arene.

Chaque cas : construit la base (tools/build_acol_db.py), lance sim_acol
(NB_LOG=1 NB_REPORT=1 NB_CHUNK=1 NB_LOG_MIN=480), analyse la trace et
verifie des conditions.  Sortie : lignes « ok » / « FAIL », exit 1 si FAIL.

Aucun test iPhone (directive d367d03) ; labo Linux x86_64 seulement.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = Path(os.environ.get("WORK", "/tmp/acolname-lab/work"))
SIM = WORK / "sim_acol"
SQLITE = str(WORK / "sqlite3_354")
OUTDIR = WORK / "cases"
OUTDIR.mkdir(parents=True, exist_ok=True)


def sym(name):
    out = subprocess.run(["nm", str(SIM)], text=True, capture_output=True).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and p[2] == name:
            return int(p[0], 16)
    raise SystemExit(f"symbol {name} not found in {SIM}")


def payload_hex(z, xdel, db, flags, byte56=0):
    sys.path.insert(0, str(HERE))
    import mkpayload
    return mkpayload.build(z=z, xdel=xdel, db=db, flags=flags, byte56=byte56).hex()


def build_db(tag, n480, nwarm, nftc, cb, ca, pay_hex):
    pay = OUTDIR / f"{tag}.payload.hex"
    pay.write_text(pay_hex + "\n")
    db = OUTDIR / f"{tag}.db"
    r = subprocess.run(
        [sys.executable, str(HERE / "build_acol_db.py"), str(db), "--n480", str(n480),
         "--nwarm", str(nwarm), "--nftc", str(nftc), "--content-before", str(cb),
         "--content-after", str(ca), "--payload-file", str(pay)],
        env=dict(os.environ, SQLITE=SQLITE), capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"build {tag} failed: {r.stderr[:300]}")
    return db


def run_sim(tag, db):
    outdb = OUTDIR / f"{tag}.out.db"
    outdb.unlink(missing_ok=True)
    env = dict(os.environ, NB_LOG="1", NB_REPORT="1", NB_CHUNK="1", NB_LOG_MIN="480")
    r = subprocess.run([str(SIM), "run", str(db), str(outdb)], env=env,
                       capture_output=True, text=True, timeout=120)
    (OUTDIR / f"{tag}.err").write_text(r.stderr)
    (OUTDIR / f"{tag}.out").write_text(r.stdout)
    return r.returncode, r.stdout, r.stderr


def parse(tag, err, out):
    d = {"tag": tag, "out": out}
    m = re.search(r"XZAFTER merge=\d+ .*?over=(\d+) zone=\w+ chunk=(\d+) bidx=(\d+) overflow_bytes\(\d+\)=([0-9a-f]+)", err)
    if m:
        d["over"], d["chunk"], d["bidx"], d["ovhex"] = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
    m = re.search(r"NBMERGE end out\.n=(\d+) nSpace=(\d+)", err)
    if m:
        d["out_n"], d["nspace"] = int(m.group(1)), int(m.group(2))
    m = re.search(r"XZARENA tag=overflow end=\S+ == chunk=(\d+) binblk=(\d+) size=\d+ slot0_seq=(-?\d+) slot0_req=(\d+) slot0_alive=(\d+)", err)
    if m:
        d["arena_bin"], d["arena_seq"], d["arena_req"], d["arena_alive"] = int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))
    m = re.search(r"ACOL_XDEL_CALLED hit=(\d+) x0=(0x[0-9a-f]+)", err)
    d["hit"], d["hit_arg"] = (int(m.group(1)), int(m.group(2), 16)) if m else (0, None)
    d["marker_match"] = "ACOL_XDEL_MARKER_MATCH" in err
    m = re.search(r"ACOL_END hit=(\d+)", err)
    d["end_hit"] = int(m.group(1)) if m else None
    d["fts_survived"] = "FTS_SURVIVED" in out
    d["segv"] = "SEGV sig=" in err
    return d


def main():
    mark = sym("acol_marker")
    probe = sym("acol_xdel_probe")
    fake_db = sym("acol_fake_db")
    print(f"symbols: acol_marker=0x{mark:x} acol_xdel_probe=0x{probe:x} acol_fake_db=0x{fake_db:x}")
    ok = 0
    bad = 0

    def check(desc, cond):
        nonlocal ok, bad
        if cond:
            print(f"  ok   {desc}")
            ok += 1
        else:
            print(f"  FAIL {desc}")
            bad += 1

    pay_lab = payload_hex(mark, probe, fake_db, 0x1000, 0)
    pay_zero = payload_hex(mark, probe, fake_db, 0, 0)     # flags=0 : pas de MEM_Dyn
    expect_ov = (bytes.fromhex("06808002013c") + bytes.fromhex(pay_lab)[:30]
                 + bytes([1, 0x26]) + bytes.fromhex(pay_lab)[30:]).hex()

    # --- A. controle : parametres du depot public (n480=63, nftc=32, cb=31) ----
    print("== A. controle : parametres publics (n480=63, nwarm=29, nftc=32, cb=31, ca=1)")
    db = build_db("A_public_params", 63, 29, 32, 31, 1, pay_lab)
    rc, out, err = run_sim("A_public_params", db)
    d = parse("A", err, out)
    print("  ", {k: d.get(k) for k in ("out_n", "chunk", "bidx", "over", "hit", "fts_survived")})
    check("A : out.n=569 (57 o hors bloc), over=57", d.get("out_n") == 569 and d.get("over") == 57)
    check("A : out PAS au slot 31 (bidx=2 dans notre etat de base)", d.get("bidx") == 2)
    check("A : le voisin n'est pas l'aColName 640 (pas de XZARENA 640)", d.get("arena_bin") != 640)
    check("A : aucun appel ACOL_XDEL_CALLED (hit=0)", d["hit"] == 0)
    check("A : VACUUM rc=19 FTS_SURVIVED (pas de crash)", d["fts_survived"] and rc == 3)

    # --- B. reglage 1 : n480=92, nftc=37, cb=33 -> out slot 31, 640 slot 0 ----
    print("== B. reglage 1 : n480=92, nwarm=29, nftc=37, cb=33, ca=1, payload labo")
    db = build_db("B_tune37", 92, 29, 37, 33, 1, pay_lab)
    rc, out, err = run_sim("B_tune37", db)
    d = parse("B", err, out)
    print("  ", {k: d.get(k) for k in ("out_n", "chunk", "bidx", "over", "arena_bin", "arena_req",
                                       "arena_alive", "hit", "hit_arg", "fts_survived")})
    check("B : out.n=569 (57 o hors bloc), over=57", d.get("out_n") == 569 and d.get("over") == 57)
    check("B : out au DERNIER slot de son chunk 512 (bidx=31)", d.get("bidx") == 31)
    check("B : le chunk suivant (out+512) est un chunk 640 (binblk=640)", d.get("arena_bin") == 640)
    check("B : son slot 0 est une allocation vivante de 560 o (aColName 2 colonnes)",
          d.get("arena_req") == 560 and d.get("arena_alive") == 1)
    check("B : les 57 o debordes = [6 fixes]+filler+01 26+up (payload labo)", d.get("ovhex") == expect_ov)
    check("B : ACOL_XDEL_CALLED hit=1, x0 = &acol_marker", d["hit"] == 1 and d["hit_arg"] == mark)
    check("B : la chaine lue a l'adresse x0 est le marqueur (ACOL_XDEL_MARKER_MATCH)", d["marker_match"])
    check("B : un seul appel (ACOL_END hit=1), VACUUM rc=19 FTS_SURVIVED", d["end_hit"] == 1 and d["fts_survived"] and rc == 3)

    # --- C. reglage 2 : n480=92, nftc=39, cb=31 -> meme hit -------------------
    print("== C. reglage 2 : n480=92, nwarm=29, nftc=39, cb=31, ca=1, payload labo")
    db = build_db("C_tune39", 92, 29, 39, 31, 1, pay_lab)
    rc, out, err = run_sim("C_tune39", db)
    d = parse("C", err, out)
    print("  ", {k: d.get(k) for k in ("out_n", "chunk", "bidx", "over", "arena_bin", "arena_req",
                                       "arena_alive", "hit", "hit_arg", "fts_survived")})
    check("C : bidx=31, chunk suivant 640 slot 0 vivant 560 o",
          d.get("bidx") == 31 and d.get("arena_bin") == 640 and d.get("arena_req") == 560 and d.get("arena_alive") == 1)
    check("C : ACOL_XDEL_CALLED hit=1, x0 = &acol_marker, marqueur lu", d["hit"] == 1 and d["hit_arg"] == mark and d["marker_match"])

    # --- D. controle negatif : reglage 1 mais flags=0 (pas MEM_Dyn) -----------
    print("== D. controle negatif : reglage 1, payload flags=0 (pas de MEM_Dyn)")
    db = build_db("D_noflag", 92, 29, 37, 33, 1, pay_zero)
    rc, out, err = run_sim("D_noflag", db)
    d = parse("D", err, out)
    print("  ", {k: d.get(k) for k in ("out_n", "bidx", "arena_bin", "arena_req", "hit", "fts_survived")})
    check("D : meme geometrie (bidx=31, 640 slot 0 vivant)", d.get("bidx") == 31 and d.get("arena_bin") == 640 and d.get("arena_req") == 560)
    check("D : aucun appel ACOL_XDEL_CALLED (hit=0) sans MEM_Dyn", d["hit"] == 0)
    check("D : VACUUM rc=19 FTS_SURVIVED", d["fts_survived"] and rc == 3)

    print(f"== done: {ok} ok, {bad} FAIL")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
