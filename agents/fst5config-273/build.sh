#!/bin/sh
# build.sh - lab binary for fst5config-273 (Linux x86_64; no iPhone test,
# directive COM.md d367d03).
#   $W/sim_fc    : driver including the patched 3.54.0 amalgamation
#                  (sqlite3_fc.c: SQLITE_MALLOC/FREE/REALLOC/MALLOCSIZE ->
#                   nb_* XZone arena model + FC traces) + xz_arena.c.
#   $W/vanilla_layout : offsets/sizes of Fts5Config/Fts5FullTable/Fts5Tokenizer*
#                  in the 3.54.0 source (includes sqlite3.c).
# Usage: sh build.sh          (WORK=/tmp/fst5config-273/work ; AMAL=/tmp/nb-sq)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/fst5config-273/work}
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
if [ "${REBUILD:-0}" = 1 ] || [ ! -x sim_fc ] \
   || [ "$HERE/tools/sim_fc.c" -nt sim_fc ] || [ "$HERE/tools/xz_arena.c" -nt sim_fc ] \
   || [ "$HERE/tools/xz_sim.h" -nt sim_fc ] || [ "$HERE/tools/patch_sim_xz.py" -nt sqlite3_fc.c ] \
   || [ "$HERE/tools/patch_trace_fc.py" -nt sqlite3_fc.c ]; then
  python3 "$HERE/tools/patch_sim_xz.py" sq354/sqlite3.c sqlite3_xz.c > /dev/null
  python3 "$HERE/tools/patch_trace_fc.py" sqlite3_xz.c sqlite3_fc.c > /dev/null
  gcc -O1 -g -DNDEBUG -D_GNU_SOURCE -fno-omit-frame-pointer -no-pie -rdynamic \
      -I"$HERE/tools" -I"$WORK" -I sq354 $COMMON -o sim_fc \
      "$HERE/tools/sim_fc.c" "$HERE/tools/xz_arena.c" -lpthread -ldl -lm
fi
if [ "${REBUILD:-0}" = 1 ] || [ ! -x vanilla_layout ] || [ "$HERE/tools/vanilla_layout.c" -nt vanilla_layout ]; then
  gcc -O0 -w -D_GNU_SOURCE -I sq354 $COMMON -o vanilla_layout \
      "$HERE/tools/vanilla_layout.c" -lpthread -ldl -lm
fi
echo "built in $WORK: sim_fc vanilla_layout"
