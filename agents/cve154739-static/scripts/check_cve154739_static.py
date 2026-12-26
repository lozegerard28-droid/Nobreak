#!/usr/bin/env python3
"""cve154739-static — vérification statique de CVE-2026-154739 dans libsqlite3 27.3.

Cible : /tmp/nb-ios-sqlite/out/libsqlite3.dylib (iOS 27.3 / 24C69, arm64e,
sha256 9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e).
Outils : /tmp/nb-ios-venv/bin/python (capstone 5.0.7 + lief).

Faits vérifiés :
  1. `sqlite3Fts5ConfigSetValue` (0x19e8ecf60) : le handler de la clé "pgsz"
     (chaîne à 0x19e9437f4) accepte 32 <= pgsz <= 65536 et stocke la valeur
     telle quelle dans Fts5Config.pgsz (+0xc4) : pas de plafond à
     0xFFFF - FTS5_DATA_PADDING = 65515 (correctif upstream 2f98790 / bbbd431a20,
     16/12/2026).
  2. Le constant 65515 (0xffeb) n'apparaît nulle part dans __text du binaire.
  3. Le binaire est bâti sur SQLite 3.54.0 (fork Apple du 09/04/2026, chaîne
     SQLITE_SOURCE_ID à 0x19e944405), antérieur au correctif (16/12/2026,
     postérieur à 3.55.0 du 07/12/2026). fts5ExprNearIsMatch et fts5WriteFlushLeaf
     sont identiques entre 3.54.0 et 3.55.0 ; fts5ExprNearTest ne gagne dans
     3.55.0 qu'une boucle de nettoyage (pas le zéro-padding, ajouté par 2f98790).
  4. Les fonctions internes fts5ExprNearTest / fts5ExprNearIsMatch n'ont pas pu
     être localisées avec certitude dans le binaire (FTS5 non symbolisé, LTO :
     aucune fonction auto-récursive dans la plage FTS5) ; le volet « zéro-padding »
     n'est donc pas vérifié directement — voir RAPPORT.md §Limites.
"""
import hashlib
import re
import struct
import sys

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA

DYLIB = "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
EXPECTED = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
BASE = 0x19e790000
TEXT_SIZE = 0x1bc000

# Adresses relevées (libsqlite3 27.3, non décalées)
A_STR_PGSZ = 0x19e9437f4       # chaîne "pgsz"
A_FTS5CONFIGSETVALUE = 0x19e8ecf60
A_PGSZ_HANDLER = 0x19e8ed318   # début du handler pgsz (entrée après le dispatch)
A_RANGE_CHECK = 0x19e8ed334
A_STORE_PGSZ = 0x19e8ed34c     # str w8, [x0, #0xc4]
A_SOURCE_ID_STR = 0x19e944405  # "fts5: 2026-04-09 12:25:13 8fa8248e...73aapl"
A_FTS5_INIT = 0x19e8bdbec      # sqlite3Fts5Init (enregistre le module "fts5")


def main():
    data = open(DYLIB, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print("== 0. binaire")
    print("  fichier :", DYLIB)
    print("  sha256  :", sha)
    assert sha == EXPECTED, "sha256 inattendu"
    print("  forme   : OK (27.3 / 24C69)")

    macho = lief.MachO.parse(DYLIB).at(0)
    segs = [(s.virtual_address, s.virtual_address + s.virtual_size, s.file_offset,
             s.file_size, s.name) for s in macho.segments]

    def off(va):
        for v0, v1, fo, fs, _ in segs:
            if v0 <= va < v1:
                return fo + (va - v0)
        return None

    def rdstr(va, n=96):
        o = off(va)
        e = data.index(b"\0", o)
        return data[o:e][:n].decode("latin1")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.skipdata = True

    print("\n== 1. chaîne SQLITE_SOURCE_ID (version FTS5/Apple)")
    print("  %s : %r" % (hex(A_SOURCE_ID_STR), rdstr(A_SOURCE_ID_STR)))
    print("  -> SQLite 3.54.0, fork Apple 'aapl' du 09/04/2026")

    print("\n== 2. handler pgsz de sqlite3Fts5ConfigSetValue (%s)" % hex(A_FTS5CONFIGSETVALUE))
    print("  chaîne \"pgsz\" à %s : %r" % (hex(A_STR_PGSZ), rdstr(A_STR_PGSZ, 12)))
    code = data[off(A_PGSZ_HANDLER):off(A_PGSZ_HANDLER) + 4 * 28]
    ins = list(md.disasm(code, A_PGSZ_HANDLER))
    for i in ins[:16]:
        print("  %#x: %-9s %s" % (i.address, i.mnemonic, i.op_str))

    # Le test de plage 32..65536 se lit : w9 = pgsz - 65537 ; rejet si (u32)w9 <= 0xFFFF001E
    seq = [(i.mnemonic, i.op_str) for i in ins]
    ok_range = (
        ("mov", "w9, #-0x10001") in seq            # 0xFFFEFFFF = -65537
        and ("add", "w9, w8, w9") in seq            # w9 = pgsz - 65537
        and ("mov", "w10, #-0xffe2") in seq         # 0xFFFF001E
        and any(m == "cmp" and o == "w9, w10" for m, o in seq)
        and any(m == "str" and o == "w8, [x0, #0xc4]" for m, o in seq)
    )
    print("  accepte 32 <= pgsz <= 65536 (pas de plafond 65515) :", ok_range)
    assert ok_range
    # bornes : pgsz=65536 -> w9 = -1 = 0xFFFFFFFF > 0xFFFF001E -> accepté ;
    #          pgsz=65537 -> w9 = 0 <= 0xFFFF001E -> rejeté ;
    #          pgsz=31    -> w9 = 0xFFFF001E <= 0xFFFF001E -> rejeté ; pgsz=32 -> accepté.
    def u32(x):
        return x & 0xFFFFFFFF
    assert u32(65537 - 65537) <= 0xFFFF001E          # 65537 rejeté
    assert u32(31 - 65537) <= 0xFFFF001E             # 31 rejeté
    assert not (u32(32 - 65537) <= 0xFFFF001E)       # 32 accepté
    assert not (u32(65536 - 65537) <= 0xFFFF001E)    # 65536 accepté
    print("  bornes vérifiées : 31 rejeté, 32 accepté, 65536 ACCEPTÉ, 65537 rejeté")
    print("  correctif attendu (2f98790) : pConfig->pgsz = MIN(pgsz, 0xFFFF-20=65515)")
    print("  ici : str w8, [x0, #0xc4] direct, aucun csel/cmp vers 0xffeb -> ABSENT")

    print("\n== 3. recherche du constant 65515 (0xffeb) dans tout __text")
    text = data[off(BASE):off(BASE) + TEXT_SIZE]
    hits = []
    for i in md.disasm(text, BASE):
        if "0xffeb" in i.op_str or "#65515" in i.op_str:
            hits.append("%#x: %s %s" % (i.address, i.mnemonic, i.op_str))
    print("  occurrences :", hits[:10], "total =", len(hits))
    assert len(hits) == 0

    print("\n== 4. sqlite3Fts5Init présent (module FTS5 utilisable par BackupAgent2)")
    ins = list(md.disasm(data[off(A_FTS5_INIT):off(A_FTS5_INIT) + 4 * 6], A_FTS5_INIT))
    for i in ins[:5]:
        print("  %#x: %-9s %s" % (i.address, i.mnemonic, i.op_str))
    print("  (enregistrement du module 'fts5' ; cf. agents/apple-offsets/RAPPORT.md)")

    print("\n== 5. verdict")
    print("  DÉFAUT PRINCIPAL PRÉSENT : le plafond pgsz est absent ; pgsz=65536 est")
    print("  accepté et stocké dans Fts5Config.pgsz (+0xc4), donc une page feuille")
    print("  FTS5 peut dépasser 0xFFFF octets et son champ szLeaf (u16) boucle")
    print("  (ex. 65 545 -> 9). VULNÉRABLE (volet plafond pgsz, prouvé).")
    print("  Le volet zéro-padding de fts5ExprNearTest n'est pas localisé dans le")
    print("  binaire ; il n'existe qu'après le 16/12/2026 (3.54.0 : code identique à")
    print("  3.55.0, qui ne contient pas encore ce correctif).")
    print("\nOK: toutes les assertions passent")


if __name__ == "__main__":
    main()
