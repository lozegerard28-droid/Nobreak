#!/bin/sh
# build.sh - arbwrite-xz lab binaries (Linux x86_64; no iPhone test, d367d03).
#   $W/sqlite3_354 : SQLite 3.54.0 CLI (build_acol_db.py uses it)
#   $W/sim_arb     : driver (sim_arb.c includes the patched amalgamation
#                    sqlite3_xz.c -> nb_malloc/nb_free = XZone model) + xz_arena.c
# Usage : sh build.sh     (WORK=/tmp/arbwrite-xz/work ; NB_SQ=/tmp/nb-sq)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/arbwrite-xz/work}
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
if [ "${REBUILD:-0}" = 1 ] || [ ! -x sqlite3_354 ] || [ ! -x sim_arb ] \
   || [ "$HERE/sim_arb.c" -nt sim_arb ] || [ "$HERE/xz_arena.c" -nt sim_arb ] \
   || [ "$HERE/xz_sim.h" -nt sim_arb ] || [ "$HERE/patch_sim_xz.py" -nt sqlite3_xz.c ]; then
  python3 "$HERE/patch_sim_xz.py" sq354/sqlite3.c sqlite3_xz.c > /dev/null
  ( gcc -O1 -g $COMMON -o sqlite3_354 sq354/sqlite3.c sq354/shell.c -lm ) &
  ( gcc -O1 -g -DNDEBUG -D_GNU_SOURCE -fno-omit-frame-pointer -no-pie -rdynamic \
      -I"$HERE" -I"$WORK" -I sq354 $COMMON -o sim_arb "$HERE/sim_arb.c" "$HERE/xz_arena.c" \
      -lpthread -ldl -lm ) &
  wait
fi
echo "built in $WORK: sqlite3_354 sim_arb"
