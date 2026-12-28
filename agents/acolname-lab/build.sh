#!/bin/sh
# build.sh - binaires du sous-agent acolname-lab (labo Linux x86_64).
# Usage : sh build.sh     (sorties dans $WORK, defaut /tmp/acolname-lab/work)
# Amalgames : /tmp/nb-sq/sqlite-amalgamation-3540000 (repli : telechargement).
# Aucun test iPhone (directive d367d03).
# Le modele XZone xz_arena.c est une copie de agents/pub145459-lab/xz_sim.c
# (lui-meme copie de agents/fts5-filter/) avec les chunks tiny/small tailles
# dans UNE arene contigue (adjacence inter-classes, cf. rapport) + traces
# XZCHUNK / XZARENA.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/acolname-lab/work}
AMAL=${AMAL:-/tmp/nb-sq}
mkdir -p "$WORK"
cd "$WORK"
if [ ! -d sq354 ]; then
  if [ -d "$AMAL/sqlite-amalgamation-3540000" ]; then
    cp -r "$AMAL/sqlite-amalgamation-3540000" sq354
  else
    curl -sSL --max-time 240 -o amal354.zip https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
    unzip -q -o amal354.zip && cp -r sqlite-amalgamation-3540000 sq354
  fi
fi
COMMON=$(cat "$HERE/flags.txt")
ASAN="-fsanitize=address -fno-omit-frame-pointer"
if [ "${REBUILD:-0}" = 1 ] || [ ! -x sqlite3_354 ] || [ ! -x sqlite3_354_asan ] || [ ! -x sim_acol ]; then
  ( gcc -O1 -g $COMMON -o sqlite3_354 sq354/sqlite3.c sq354/shell.c -lm ) &
  ( gcc -O1 -g $ASAN $COMMON -o sqlite3_354_asan sq354/sqlite3.c sq354/shell.c -lm ) &
  wait
  python3 "$HERE/patch_sim_xz.py" sq354/sqlite3.c sqlite3_xz.c > /dev/null
  gcc -O1 -g -DNDEBUG -fno-omit-frame-pointer -c -I"$HERE" -I sq354 $COMMON -o sqlite3_xz.o sqlite3_xz.c
fi
if [ "${REBUILD:-0}" = 1 ] || [ ! -x sim_acol ] || [ "$HERE/sim_acol.c" -nt sim_acol ] || [ "$HERE/xz_arena.c" -nt sim_acol ]; then
  gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE" -I sq354 \
      $COMMON -o sim_acol "$HERE/sim_acol.c" sqlite3_xz.o "$HERE/xz_arena.c" \
      -lpthread -ldl -lm
fi
echo "built in $WORK: sqlite3_354 sqlite3_354_asan sim_acol"
