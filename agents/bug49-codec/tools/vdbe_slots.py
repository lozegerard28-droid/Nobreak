#!/usr/bin/env python3
"""vdbe_slots.py - ce que le flux bug 49 peut ecrire dans une slot VdbeOp.

VdbeOp (SQLite 3.54.0 + SQLITE_ENABLE_STMT_SCANSTATUS, 40 octets) :
  0      u8   opcode
  1      i8   p4type
  2..3   u16  p5
  4..7   i32  p1
  8..11  i32  p2
  12..15 i32  p3
  16..23 u64  p4
  24..31 u64  nExec
  32..39 u64  nCycle

L'ecriture dans le voisin est T + 0x00 : T (fenetre valide, cf. window.py)
remplace les octets 0..|T|-1 de la slot, l'octet 0x00 tombe a l'offset |T|,
et les octets d'origine reprennent a |T|+1.

Numérotation Apple 27.3 : agents/blueprint-root/out/apple_ops.tsv
(0 Savepoint, 8 Init, 9 Goto, 72 Halt, 73 Integer, 79 Blob, 81 Move,
 86 ResultRow, 102 SetCookie, 112 Concat, 150 SqlExec, 189 Noop, 190 Explain).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TSV = os.path.join(HERE, "..", "..", "blueprint-root", "out", "apple_ops.tsv")

SLOT = [("opcode", 0, 1), ("p4type", 1, 1), ("p5", 2, 2), ("p1", 4, 4),
        ("p2", 8, 4), ("p3", 12, 4), ("p4", 16, 8), ("nExec", 24, 8),
        ("nCycle", 32, 8)]


def load_ops():
    ops = {}
    for line in open(TSV):
        a, name, v = line.rstrip("\n").split("\t")
        ops[int(a)] = (name, int(v) if v.strip() else -1)
    return ops


def field_at(off):
    for n, s, l in SLOT:
        if s <= off < s + l:
            return n, off - s
    return "?", 0


def prefix_table(maxlen=8):
    print("== Effet d'un prefixe T de longueur |T| (octets 0..|T|-1 = T, |T| = 0x00, puis origine)")
    for L in list(range(1, maxlen + 1)) + [39, 40]:
        # octets ecrits : T puis 0x00 sur l'offset L
        touched = []
        for off in range(0, L + 1):
            n = field_at(off)[0]
            if not touched or touched[-1] != n:
                touched.append(n)
        print("  |T|=%-2d : champs touches = %-28s | octet %d (0x00) tombe dans %s" %
              (L, ", ".join(touched), L, field_at(L)[0]))


def main():
    ops = load_ops()
    print("== Apple 27.3 : %d opcodes (table %s)" % (len(ops), os.path.relpath(TSV, HERE)))
    single = [(a, ops[a][0]) for a in sorted(ops) if 2 <= a <= 127]
    high = [(a, ops[a][0]) for a in sorted(ops) if a >= 128]
    print("opcodes accessibles comme 1er octet seul (2..127) : %d" % len(single))
    print("  ex. :", ", ".join("%s=%d" % (n, a) for a, n in single
                                if n in ("Init", "Goto", "Halt", "Integer", "Blob", "Move",
                                         "Copy", "ResultRow", "SetCookie", "Concat", "Column",
                                         "Add", "Eq", "If", "IfPos", "Once", "Return", "Rewind",
                                         "Next", "Close", "String", "Null")))
    print("opcodes >= 128 (il faut |T| >= 2 : [octet][p4type<0x80]) : %d" % len(high))
    print("  ex. :", ", ".join("%s=%d" % (n, a) for a, n in high
                                if n in ("SqlExec", "Noop", "Explain", "String8", "OpenRead",
                                         "OpenWrite", "Insert", "IdxInsert", "NotFound", "SeekGE")))
    prefix_table()
    # quelques cibles concretes encodables
    from encode import encode_target
    for label, T in [("swap Halt (1 o)", b"\x48"),
                     ("Noop (2 o, p4type=0x7f)", b"\xbd\x7f"),
                     ("swap SetCookie (1 o)", b"\x66"),
                     ("swap Init (1 o)", b"\x08")]:
        try:
            r = encode_target(T)
            print("  cible %-26s T=%-8s |S|=%-3d m=%-2d v0=%d ok=%s"
                  % (label, T.hex(), len(r["S"]), r["m"], r["v0"], r["ok"]))
        except Exception as e:
            print("  cible %-26s ECHEC %s" % (label, e))
    # slot complet Noop (40 octets non nuls)
    noop40 = bytes([0xBD, 0x7F]) + b"\x7f" * 38
    try:
        r = encode_target(noop40)
        print("  slot complet Noop 40 o : ok=%s m=%d |S|=%d" % (r["ok"], r["m"], len(r["S"])))
    except Exception as e:
        print("  slot complet Noop 40 o : ECHEC %s" % e)


if __name__ == "__main__":
    main()
