#!/bin/sh
# build.sh - lab binary for leak256-273 (Linux x86_64; no iPhone test, directive COM.md d367d03).
#   $W/sim_l256 : driver including the patched 3.54.0 amalgamation (sqlite3_xz.c:
#                 SQLITE_MALLOC/FREE/REALLOC/MALLOCSIZE -> nb_* XZone arena model)
#                 + xz_arena.c (copied from agents/arbwrite-xz, fixed arena base).
# Usage: sh build.sh          (WORK=/tmp/leak256-273/work ; AMAL=/tmp/nb-sq)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/leak256-273/work}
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
if [ "${REBUILD:-0}" = 1 ] || [ ! -x sim_l256 ] \
   || [ "$HERE/tools/sim_l256.c" -nt sim_l256 ] || [ "$HERE/tools/xz_arena.c" -nt sim_l256 ] \
   || [ "$HERE/tools/xz_sim.h" -nt sim_l256 ] || [ "$HERE/tools/patch_sim_xz.py" -nt sqlite3_xz.c ]; then
  python3 "$HERE/tools/patch_sim_xz.py" sq354/sqlite3.c sqlite3_xz.c > /dev/null
  gcc -O1 -g -DNDEBUG -D_GNU_SOURCE -fno-omit-frame-pointer -no-pie -rdynamic \
      -I"$HERE/tools" -I"$WORK" -I sq354 $COMMON -o sim_l256 \
      "$HERE/tools/sim_l256.c" "$HERE/tools/xz_arena.c" -lpthread -ldl -lm
fi
echo "built in $WORK: sim_l256"
