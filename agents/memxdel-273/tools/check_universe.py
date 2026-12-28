#!/usr/bin/env python3
"""check_universe.py - what the 5,440 portable signed slots (auth=1, key=IA,
addrDiv=0) of agents/universe2 offer for a single-argument call fn(z), where z is
the (chosen) 64-bit value placed in Mem.z and the call is the `blraaz x8` xDel
call of libsqlite3 27.3.

Reads agents/universe2/out/auth_div0.tsv (read-only).  Cross-checks the 24
non-null aSyscall slots against agents/syscall-hijack-static/RAPPORT.md (table
copied below, target addresses verified there against libsqlite3 27.3).

Run: python3 tools/check_universe.py
"""
import csv
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
TSV = os.path.join(REPO, "universe2", "out", "auth_div0.tsv")

# aSyscall table of libsqlite3 27.3 (agents/syscall-hijack-static/RAPPORT.md §1):
# name, slot, target (= what the signed slot points to), kind for fn(z)
ASYS = [
    ("open",        0x1ef3aaaa8, 0x19e8332ec, "wrapper open(z, x1, x2) ; x1/x2 non fixes"),
    ("close",       0x1ef3aaac0, 0x19e83334c, "wrapper close(z) -> fd = valeur de z, EBADF"),
    ("access",      0x1ef3aaad8, 0x23fd895c4, "access(z, x1) ; x1=0 -> F_OK (mesure 27.2.1)"),
    ("getcwd",      0x1ef3aaaf0, 0x18953cf94, "getcwd(z, x1) ; ecrit dans z si x1 >= taille"),
    ("stat",        0x1ef3aab08, 0x23fd8983c, "stat(z, x1) ; x1 non controle"),
    ("fstat",       0x1ef3aab20, 0x23fd843d4, "fstat(z, x1) ; z n'est pas un fd"),
    ("ftruncate",   0x1ef3aab38, 0x23fd8b354, "ftruncate(z, x1) ; z n'est pas un fd"),
    ("fcntl",       0x1ef3aab50, 0x23fd88bd0, "fcntl(z, x1, x2) ; z n'est pas un fd"),
    ("read",        0x1ef3aab68, 0x23fd88ee0, "read(z, x1, x2) ; z n'est pas un fd"),
    ("pread",       0x1ef3aab80, 0x23fd841d8, "pread(z, x1, x2, x3) ; z n'est pas un fd"),
    ("write",       0x1ef3aabb0, 0x19e833368, "write(z, x1, x2) ; z n'est pas un fd -> EBADF"),
    ("pwrite",      0x1ef3aabc8, 0x19e833394, "pwrite(z, x1, x2, x3) ; z n'est pas un fd"),
    ("fchmod",      0x1ef3aabf8, 0x23fd8bbf4, "fchmod(z, x1) ; z n'est pas un fd"),
    ("unlink",      0x1ef3aac28, 0x23fd89490, "unlink(z) : SUPPRIME le chemin z (x1 ignore)"),
    ("openDirectory", 0x1ef3aac40, 0x19e7a8370, "wrapper open dir (O_RDONLY), ecrit fd a [x1]"),
    ("mkdir",       0x1ef3aac58, 0x23fd89438, "mkdir(z, x1) : cree le repertoire z, mode = x1"),
    ("rmdir",       0x1ef3aac70, 0x23fd88b20, "rmdir(z) : SUPPRIME le repertoire z"),
    ("fchown",      0x1ef3aac88, 0x23fd885c4, "fchown(z, x1, x2) ; z n'est pas un fd"),
    ("geteuid",     0x1ef3aaca0, 0x23fd89b18, "geteuid() : sans effet (retour ignore)"),
    ("mmap",        0x1ef3aacb8, 0x23fd89d8c, "mmap(z, x1, x2, x3) ; x1..x3 non controles"),
    ("munmap",      0x1ef3aacd0, 0x23fd8a344, "munmap(z, x1) ; x1 non controle"),
    ("getpagesize", 0x1ef3aad00, 0x19e8333c8, "wrapper getpagesize() : sans effet"),
    ("readlink",    0x1ef3aad18, 0x23fd88a70, "readlink(z, x1, x2) ; x1/x2 non controles"),
    ("lstat",       0x1ef3aad30, 0x23fd8961c, "lstat(z, x1) ; x1 non controle"),
]
FORBIDDEN = re.compile(r"(?<![A-Za-z])(dlopen|dlsym|execve|execl|execv|posix_spawn|popen|system|fork|mprotect|setcontext|longjmp|ptrace)(?![A-Za-z])", re.I)


def main():
    rows = list(csv.DictReader(open(TSV), delimiter="\t"))
    slots = {int(r["slot"], 16): r for r in rows}
    targets = {r["target"] for r in rows}
    print("universe: %d slots, %d cibles uniques" % (len(rows), len(targets)))
    assert len(rows) == 5440, len(rows)
    assert len(targets) == 4361, len(targets)
    ok = fail = 0
    # 1) aSyscall slots cross-check
    for name, slot, tgt, kind in ASYS:
        r = slots.get(slot)
        good = r is not None and int(r["target"], 16) == tgt and r["lib"] == "libsqlite3.dylib"
        print("%s aSyscall.%-12s slot %#x -> %#x  %s" % ("ok  " if good else "FAIL", name, slot, tgt, kind))
        ok, fail = (ok + 1, fail) if good else (ok, fail + 1)
    # 2) no exec/dlopen-class target in the 4,361 targets (symbol column)
    bad = sorted({r["symbol"] for r in rows if FORBIDDEN.search(r["symbol"])})
    print("%s aucun symbole dlopen/exec*/system/posix_spawn/mprotect/setcontext/longjmp/ptrace (%d)" % ("ok  " if not bad else "FAIL", len(bad)))
    if bad:
        for b in bad[:10]:
            print("   ", b)
        fail += 1
    else:
        ok += 1
    # 3) one-argument side effects: unlink / rmdir (1 arg) ; mkdir (arg + mode=x1)
    print("candidats 1 argument utiles (x0 = z, valeur 64 bits choisie) :")
    for nm in ("unlink", "rmdir", "mkdir"):
        row = [a for a in ASYS if a[0] == nm][0]
        print("  %-6s slot %#x -> %#x  %s" % (nm, row[1], row[2], row[3]))
    print("checks: %d ok, %d FAIL" % (ok, fail))
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
