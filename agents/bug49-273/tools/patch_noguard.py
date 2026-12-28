#!/usr/bin/env python3
"""patch_noguard.py <sqlite3.c 3.54.0> <out sqlite3.c> : controle negatif.

Retire le garde du 12/06/2026 (85afd8e291) de fts3PutDeltaVarint : le corps
redevient celui de 3.53.0 (ecriture inconditionnelle du delta). Sert a montrer
que le debordement du bug 49 a bien besoin de ce garde.
"""
import sys

s = open(sys.argv[1]).read()
old = """  if( iVal-(*piPrev)>=0 ){
    /* Refuse to write a negative delta integer. This only happens with a
    ** corrupt db (see the assert above) and can cause buffer overwrites
    ** in some cases.  */
    *pp += sqlite3Fts3PutVarint(*pp, iVal-*piPrev);
    *piPrev = iVal;
  }"""
new = """  *pp += sqlite3Fts3PutVarint(*pp, iVal-*piPrev);
  *piPrev = iVal;"""
assert s.count(old) == 1, s.count(old)
open(sys.argv[2], "w").write(s.replace(old, new))
print("noguard patched")
