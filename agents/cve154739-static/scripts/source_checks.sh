#!/bin/sh
# cve154739-static — comparaison source 3.54.0 vs 3.55.0 (amalgames) et rappel du correctif.
# Sortie : out/source_diffs.txt. Sans amalgame dans /tmp/nb-sq, écrit seulement un avis.
set -eu
cd "$(dirname "$0")"
A354=/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c
A355=/tmp/nb-sq/sqlite-amalgamation-3550000/sqlite3.c
OUT=../out/source_diffs.txt
T1=$(mktemp) ; T2=$(mktemp) ; T3=$(mktemp)
trap 'rm -f "$T1" "$T2" "$T3"' EXIT
{
  echo "== comparaison fonction par fonction 3.54.0 (base Apple) vs 3.55.0 (07/12/2026)"
  if [ ! -f "$A354" ] || [ ! -f "$A355" ]; then
    echo "  (amalgames absents de /tmp/nb-sq : comparaison non refaite)"
  else
    for fn in fts5ExprNearTest fts5ExprNearIsMatch sqlite3Fts5ConfigSetValue fts5WriteFlushLeaf; do
      sed -n "/^static [a-zA-Z0-9_ *]*$fn(/,/^}/p" "$A354" > "$T1"
      sed -n "/^static [a-zA-Z0-9_ *]*$fn(/,/^}/p" "$A355" > "$T2"
      if cmp -s "$T1" "$T2"; then
        echo "  $fn : IDENTIQUE entre 3.54.0 et 3.55.0"
      else
        echo "  $fn : DIFFERE entre 3.54.0 et 3.55.0 :"
        diff "$T1" "$T2" > "$T3" || true
        sed 's/^/    /' "$T3" | head -20
      fi
    done
  fi
  echo
  echo "== correctif upstream 2f98790dd224128726c92a5771334d50fbab5f3a (Fossil bbbd431a20, 16/12/2026)"
  echo "  (postérieur à 3.55.0 : 'SQLite through 3.55.0' est affecté)"
  echo "  ext/fts5/fts5_config.c : pConfig->pgsz = MIN(pgsz, (0xFFFF - FTS5_DATA_PADDING))  [65515]"
  echo "  ext/fts5/fts5_expr.c   : fts5BufferGrow(&rc, pBuf, pIter->nData+8) + memset(pad, 0, 8)"
  echo "  ext/fts5/fts5_index.c  : assert_nc( pPage->buf.n<=0xFFFF ) avant fts5PutU16 (assert, release : inerte)"
} > "$OUT"
cat "$OUT"
