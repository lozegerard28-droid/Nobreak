#!/bin/sh
# build.sh - xzone-geo lab binary (Linux x86_64; no iPhone test, directive COM.md d367d03).
#   $W/sim_xg : driver including the 3.54.0 amalgamation (sqlite3_fc.c: XZone
#               arena patch + FC traces) and our xz_arena.c with the
#               NB_XZ_FIFO / NB_XZ_MAG / NB_XZ_ZERO_OFF sensitivity variants.
# Usage: sh build.sh          (WORK=/tmp/xzone-geo/work ; AMAL=/tmp/nb-sq)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/xzone-geo/work}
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
COMMON=$(cat "$HERE/tools/flags.txt")
if [ "${REBUILD:-0}" = 1 ] || [ ! -x sim_xg ] \
   || [ "$HERE/tools/sim_xg.c" -nt sim_xg ] || [ "$HERE/tools/xz_arena.c" -nt sim_xg ] \
   || [ "$HERE/tools/xz_sim.h" -nt sim_xg ] || [ "$HERE/tools/patch_sim_xz.py" -nt sqlite3_fc.c ] \
   || [ "$HERE/tools/patch_trace_fc.py" -nt sqlite3_fc.c ]; then
  python3 "$HERE/tools/patch_sim_xz.py" sq354/sqlite3.c sqlite3_xz.c > /dev/null
  python3 "$HERE/tools/patch_trace_fc.py" sqlite3_xz.c sqlite3_fc.c > /dev/null
  gcc -O1 -g -DNDEBUG -D_GNU_SOURCE -fno-omit-frame-pointer -no-pie -rdynamic \
      -I"$HERE/tools" -I"$WORK" -I sq354 $COMMON -o sim_xg \
      "$HERE/tools/sim_xg.c" "$HERE/tools/xz_arena.c" -lpthread -ldl -lm
fi
echo "built in $WORK: sim_xg"
