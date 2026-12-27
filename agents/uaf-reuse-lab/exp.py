#!/usr/bin/env python3
"""exp.py -- uaf-reuse-lab (vague 25) : rejoue les experiences et resume.

Pour chaque UAF (bug 28 R-Tree/Btree ; e6289517ea autoindex) :
  - reproduit sous ASan (allocateur journalise "log") ;
  - rejoue avec le simulateur XZone (alloc=xz : bloc remis a zero + cookie/lien
    16 o a la liberation) et avec contenu conserve (alloc=xzk) ;
  - variantes bug 28 avec un vtab FTS5 / FTS4 en transaction AVANT le R-Tree ;
  - compte les allocations (A/R) dans la fenetre [liberation du bloc .. relecture].

Usage : WORK=/tmp/uaf-reuse-lab python3 exp.py   (ecrit logs/summary.txt)
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("WORK", "/tmp/uaf-reuse-lab")
LOGS = os.path.join(HERE, "logs")
os.makedirs(LOGS, exist_ok=True)

# Table des bacs XZone (allocator-273) -- doit etre identique a XBINS de harness.c
XBINS = [16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512,
         640, 768, 896, 1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 5120,
         6144, 7168, 8192, 10240, 12288, 14336, 16384, 20480, 24576, 28672, 32768]


def binof(n):
    for b in XBINS:
        if n <= b:
            return b
    return None


def check_xbins():
    src = open(os.path.join(HERE, "harness.c")).read()
    m = re.search(r"XBINS\[\] = \{(.*?)\};", src, re.S)
    got = [int(x) for x in re.findall(r"\d+", m.group(1))]
    assert got == XBINS, "XBINS de harness.c != table de exp.py"


def run(name, argv, env_extra=None):
    """Lance une commande, ecrit <name>.out/.err dans logs/, renvoie (rc, out, err)."""
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0"
    env["WORK"] = W
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(argv, cwd=W, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    open(os.path.join(LOGS, name + ".out"), "w").write(p.stdout)
    open(os.path.join(LOGS, name + ".err"), "w").write(p.stderr)
    return p.returncode, p.stdout, p.stderr


def events(logfile):
    """Liste [(seq, kind, a, b)] d'un journal du harnais."""
    ev = []
    for line in open(logfile, errors="replace"):
        t = line.split()
        if not t:
            continue
        if t[0] == "@@":
            ev.append((int(t[1]), "M", t[2], t[3] if len(t) > 3 else ""))
        elif t[0] == "A":
            ev.append((int(t[1]), "A", int(t[2]), t[3]))
        elif t[0] == "F":
            ev.append((int(t[1]), "F", 0, t[2]))
        elif t[0] == "R":
            ev.append((int(t[1]), "R", int(t[3]), t[4]))
    return ev


def window_after(logfile, anchor, start, end):
    """Compte A/R/F entre le marqueur `start` (le 1er apres `anchor`) et le marqueur
    `end` (le 1er apres `start`).  Renvoie (seq_start, seq_end, nA, nR, nF, ev_start, ev_end)."""
    ev = events(logfile)
    ia = next(i for i, e in enumerate(ev) if e[1] == "M" and e[2] == anchor)
    i0 = next(i for i in range(ia + 1, len(ev)) if ev[i][1] == "M" and ev[i][2] == start)
    i1 = next(i for i in range(i0 + 1, len(ev)) if ev[i][1] == "M" and ev[i][2] == end)
    seg = ev[i0 + 1:i1]
    nA = sum(1 for e in seg if e[1] == "A")
    nR = sum(1 for e in seg if e[1] == "R")
    nF = sum(1 for e in seg if e[1] == "F")
    return ev[i0][0], ev[i1][0], nA, nR, nF, ev[i0], ev[i1]


def mark_after(logfile, seq, tag):
    """Argument du 1er marqueur `tag` de seq > seq donnee."""
    ev = events(logfile)
    return next(e[3] for e in ev if e[0] > seq and e[1] == "M" and e[2] == tag)


def main():
    check_xbins()
    out = []
    P = out.append
    P("uaf-reuse-lab -- resume (WORK=%s)" % W)
    P("")

    # --- 0. layout ---------------------------------------------------------
    rc, so, se = run("layout", [os.path.join(W, "probe_layout")])
    P("== 0. tailles/offsets (probe_layout, 3.53.0 THREADSAFE=1 release)")
    out.extend("   " + l for l in so.strip().splitlines())
    P("   -> Btree 72 o = bac XZone %d ; BtShared 152 o = bac %d ; Index+queue 176 o = bac %d"
      % (binof(72), binof(152), binof(176)))
    P("")

    # --- 1. bug 28 : chemin standard, ASan + journal ------------------------
    rc, so, se = run("bug28_asan_std", [os.path.join(W, "harness_asan"), "vac", "log",
                                        "o1.db", "o1_std.db",
                                        os.path.join(LOGS, "bug28_asan_std.log")])
    assert "heap-use-after-free" in se and "sqlite3BtreeEnter" in se
    assert "is located 17 bytes inside of 72-byte region" in se
    lf = os.path.join(LOGS, "bug28_asan_std.log")
    s0, s1, nA, nR, nF, e0, e1 = window_after(
        lf, "vac:before_BtreeClose", "btree:close:freed_Btree", "closecursor:enter")
    pb = mark_after(lf, s1, "closecursor:pBtree")
    P("== 1. bug 28, chemin standard (VACUUM INTO READONLY), ASan, alloc=log")
    P("   ASan: heap-use-after-free READ of size 1, 17 o dans une region de 72 o, sqlite3BtreeEnter")
    P("   fenetre seq %d (freed_Btree) -> %d (closecursor:enter) : A=%d R=%d F=%d"
      % (s0, s1, nA, nR, nF))
    assert (nA, nR) == (0, 0), (nA, nR)
    assert pb == e0[3], (pb, e0[3])
    P("   le site UAF relit bien le Btree libere (pBtree=%s) ; %d allocations, %d realloc, %d free dans la fenetre"
      % (pb, nA, nR, nF))
    P("")

    # --- 2. bug 28 : simulateur XZone (bloc zero) -> crash 0x28 -------------
    rc, so, se = run("bug28_asan_xz", [os.path.join(W, "harness_asan"), "vac", "xz",
                                       "o1.db", "o1_xz.db",
                                       os.path.join(LOGS, "bug28_asan_xz.log")])
    assert "SEGV on unknown address 0x000000000028" in se
    assert "sqlite3BtreeCloseCursor" in se
    s0, s1, nA, nR, nF, e0, e1 = window_after(
        os.path.join(LOGS, "bug28_asan_xz.log"),
        "vac:before_BtreeClose", "btree:close:freed_Btree", "closecursor:enter")
    P("== 2. bug 28, simulateur XZone (free = bzero + cookie/lien 16 o), ASan")
    P("   %s" % [l for l in se.splitlines() if "SEGV" in l][0].strip())
    P("   pile: %s" % [l for l in se.splitlines() if "#0 " in l][0].strip()[:120])
    P("   fenetre seq %d -> %d : A=%d R=%d F=%d" % (s0, s1, nA, nR, nF))
    assert (nA, nR) == (0, 0)
    P("")

    # --- 3. bug 28 : contenu conserve (xzk) ---------------------------------
    rc, so, se = run("bug28_asan_xzk", [os.path.join(W, "harness_asan"), "vac", "xzk",
                                        "o1.db", "o1_xzk.db",
                                        os.path.join(LOGS, "bug28_asan_xzk.log")])
    assert "SEGV" not in se and "heap-use-after-free" not in se
    P("== 3. bug 28, contenu conserve (xzk), ASan")
    P("   pas de signal ASan ; sortie: %s" % " | ".join(so.strip().splitlines()))
    P("")

    # --- 4. bug 28 : variantes FTS5 / FTS4 en transaction avant le R-Tree ---
    P("== 4. bug 28, variantes : vtab FTS5/FTS4 en transaction AVANT le R-Tree (aVTrans[0]=f, [1]=r)")
    for tag, db, rb in (("fts5", "o1_fts5.db", "fts5:rollback"),
                        ("fts4", "o1_fts4.db", "fts3:rollback")):
        rc, so, se = run("bug28_%s_asan" % tag,
                         [os.path.join(W, "harness_asan"), "vac", "log", db,
                          "o1_%s_out.db" % tag, os.path.join(LOGS, "bug28_%s_asan.log" % tag)])
        assert "heap-use-after-free" in se and "sqlite3BtreeEnter" in se, (tag, se[:300])
        lf = os.path.join(LOGS, "bug28_%s_asan.log" % tag)
        s0, s1, nA, nR, nF, e0, e1 = window_after(lf, "vac:before_BtreeClose", "btree:close:freed_Btree", "closecursor:enter")
        txt = open(lf).read()
        i_rb = txt.find("@@ ")
        pos_rb = txt.find(" " + rb + " ")
        pos_rt = txt.find(" rtree:endtx ")
        assert 0 < pos_rb < pos_rt, (tag, pos_rb, pos_rt)
        # allocations pendant le xRollback du vtab FTS (entre finaliser:call et finaliser:done)
        ev = events(lf)
        i_rb = next(i for i, e in enumerate(ev) if e[1] == "M" and e[2] == rb)
        i_fc = next(i for i in range(i_rb, -1, -1) if ev[i][1] == "M" and ev[i][2] == "finaliser:call")
        i_fd = next(i for i in range(i_fc, len(ev)) if ev[i][1] == "M" and ev[i][2] == "finaliser:done")
        nA_rb = sum(1 for e in ev[i_fc:i_fd] if e[1] in ("A", "R"))
        assert (nA, nR) == (0, 0) and nA_rb == 0, (tag, nA, nR, nA_rb)
        P("   %s: %s avant rtree:endtx ; fenetre A=%d R=%d F=%d ; A/R pendant %s = %d"
          % (tag, rb, nA, nR, nF, rb, nA_rb))
        # meme variante avec XZone : crash 0x28
        rc, so, se = run("bug28_%s_xz" % tag,
                         [os.path.join(W, "harness_asan"), "vac", "xz", db,
                          "o1_%s_xz.db" % tag, os.path.join(LOGS, "bug28_%s_xz.log" % tag)])
        assert "SEGV on unknown address 0x000000000028" in se
        P("   %s + XZone : SEGV 0x28 (sqlite3BtreeCloseCursor)" % tag)
    P("")

    # --- 5. autoindex e6289517ea, ASan + journal ----------------------------
    rc, so, se = run("ai_asan", [os.path.join(W, "harness_asan"), "sel", "log",
                                 "ai.db", "SELECT * FROM comtax;",
                                 os.path.join(LOGS, "ai_asan.log")])
    assert "heap-use-after-free" in se and "sqlite3StrICmp" in se
    assert "is located 144 bytes inside of 176-byte region" in se
    lf = os.path.join(LOGS, "ai_asan.log")
    ev = events(lf)
    i_exit = next(i for i, e in enumerate(ev) if e[1] == "M" and e[2] == "createindex:collision")
    i_exit = next(i for i in range(i_exit, len(ev)) if ev[i][1] == "M" and ev[i][2] == "createindex:exit")
    pidx = ev[i_exit][3]
    i_fr = next(i for i in range(i_exit, len(ev)) if ev[i][1] == "M" and ev[i][2] == "freeindex:freed" and ev[i][3] == pidx)
    # la lecture fautive a lieu dans le lookup dont le 'idx_lookup_done' n'est jamais atteint
    # (le journal s'arrete sur @@ ... deletetable:idx_lookup ...)
    i_lk = max(i for i, e in enumerate(ev) if e[1] == "M" and e[2] == "deletetable:idx_lookup")
    assert i_lk == len(ev) - 1, (i_lk, len(ev))
    nlk = sum(1 for e in ev[i_fr:i_lk] if e[1] == "M" and e[2] == "deletetable:idx_lookup")
    seg = ev[i_fr + 1:i_lk]
    nA = sum(1 for e in seg if e[1] == "A")
    nR = sum(1 for e in seg if e[1] == "R")
    nF = sum(1 for e in seg if e[1] == "F")
    assert (nA, nR) == (0, 0), (nA, nR)
    P("== 5. e6289517ea (collision sqlite_autoindex_*), SELECT * FROM comtax, ASan, alloc=log")
    P("   ASan: heap-use-after-free READ of size 1, 144 o dans une region de 176 o, sqlite3StrICmp")
    P("   collision: @@ %d createindex:collision ; Index libere %s a seq %d (freeindex:freed)"
      % (ev[i_exit][0], pidx, ev[i_fr][0]))
    P("   lecture fautive: %de lookup de deletetable (seq %d, pas de 'idx_lookup_done' apres)" % (nlk, ev[i_lk][0]))
    P("   fenetre seq %d (freed) -> %d (lookup fautif) : A=%d R=%d F=%d"
      % (ev[i_fr][0], ev[i_lk][0], nA, nR, nF))
    # marqueurs oomfault avant la liberation ?
    i_oom = next(i for i, e in enumerate(ev) if e[1] == "M" and e[2] == "oomfault")
    assert i_oom < i_exit
    P("   sqlite3OomFault appele a seq %d (avant exit_create_index seq %d) -> mallocFailed=1, lookaside sz=0"
      % (ev[i_oom][0], ev[i_exit][0]))
    P("")

    # --- 6. autoindex : XZone / contenu conserve / non-ASan -----------------
    P("== 6. e6289517ea, simulateur XZone (bloc zero) et contenu conserve (xzk), ASan")
    for a in ("xz", "xzk"):
        rc, so, se = run("ai_%s_asan" % a, [os.path.join(W, "harness_asan"), "sel", a,
                                            "ai.db", "SELECT * FROM comtax;",
                                            os.path.join(LOGS, "ai_%s_asan.log" % a)])
        assert "ERROR" not in se and "SEGV" not in se
        lf = os.path.join(LOGS, "ai_%s_asan.log" % a)
        ev = events(lf)
        i_exit = next(i for i, e in enumerate(ev) if e[1] == "M" and e[2] == "createindex:collision")
        i_exit = next(i for i in range(i_exit, len(ev)) if ev[i][1] == "M" and ev[i][2] == "createindex:exit")
        pidx = ev[i_exit][3]
        i_fr = next(i for i in range(i_exit, len(ev)) if ev[i][1] == "M" and ev[i][2] == "freeindex:freed" and ev[i][3] == pidx)
        i_lk = next(i for i in range(i_fr, len(ev)) if ev[i][1] == "M" and ev[i][2] == "deletetable:idx_lookup")
        nA = sum(1 for e in ev[i_fr + 1:i_lk] if e[1] == "A")
        assert nA == 0
        P("   alloc=%s : pas de signal ; %s ; A dans la fenetre = %d"
          % (a, " | ".join(so.strip().splitlines()), nA))

    # --- 7. non-ASan (glibc) : les deux UAF ne crashent pas -----------------
    rc, so, se = run("bug28_nonasan", [os.path.join(W, "harness_log"), "vac", "log",
                                       "o1.db", "o1_na.db", os.path.join(LOGS, "bug28_nonasan.log")])
    assert "VACUUM rc=1" in so and "no such table: main.r_rowid" in so
    s0, s1, nA, nR, nF, e0, e1 = window_after(
        os.path.join(LOGS, "bug28_nonasan.log"), "vac:before_BtreeClose", "btree:close:freed_Btree", "closecursor:enter")
    assert (nA, nR) == (0, 0)
    P("== 7. non-ASan (glibc, alloc=log)")
    P("   bug 28 : %s ; fenetre A=%d R=%d F=%d" % (" | ".join(so.strip().splitlines()), nA, nR, nF))
    for a in ("log", "xz", "xzk"):
        rc, so, se = run("ai_nonasan_%s" % a, [os.path.join(W, "harness_log"), "sel", a,
                                               "ai.db", "SELECT * FROM comtax;",
                                               os.path.join(LOGS, "ai_nonasan_%s.log" % a)])
        assert "prepare rc=7 err=out of memory" in so
        P("   autoindex alloc=%s : %s" % (a, " | ".join(so.strip().splitlines())))
    P("")

    P("== Reponse courte")
    P("   - bug 28 : 0 allocation SQLite (A/R) entre la liberation du Btree/BtShared et la relecture,")
    P("     sur le chemin standard et avec un vtab FTS5 ou FTS4 en transaction avant le R-Tree.")
    P("     Sous XZone (bloc 80/160 o remis a zero + cookie/lien) : crash deterministe 0x28 dans")
    P("     sqlite3BtreeCloseCursor (pBt->pCursor=0 -> pPrev=0 -> lecture pPrev->pNext a +0x28) :")
    P("     c'est exactement le crash 0x28 observe sur iPhone par duper-cves. Aucun controle.")
    P("   - e6289517ea : la collision appelle sqlite3OomFault (mallocFailed=1, lookaside sz=0) AVANT")
    P("     la liberation -> aucune allocation SQLite ensuite ; le bloc Index de 176 o (bac 192) n'est")
    P("     jamais recouvert. Sous XZone il est zero -> sqlite3StrICmp lit \"\" -> pas de crash,")
    P("     resultat 'out of memory (7)'. Aucun controle, aucune fuite.")
    txt = "\n".join(out) + "\n"
    open(os.path.join(LOGS, "summary.txt"), "w").write(txt)
    print(txt)


if __name__ == "__main__":
    main()
