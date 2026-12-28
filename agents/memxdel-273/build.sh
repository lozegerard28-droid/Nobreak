#!/bin/sh
# build.sh - construit mem_layout (offsets de struct sqlite3_value / Mem dans l'amalgame
# vanilla 3.54.0) dans /tmp/memxdel-273 ; labo seulement, aucun test iPhone.
# Usage : sh build.sh     (amalgame attendu dans /tmp/nb-sq/sqlite-amalgamation-3540000)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/memxdel-273}
AMAL=${AMAL:-/tmp/nb-sq/sqlite-amalgamation-3540000}
mkdir -p "$W"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  echo "amalgame absent: $AMAL/sqlite3.c" >&2
  echo "  (curl -sSL -o /tmp/nb-sq/a354.zip https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip && unzip -q -o ...)" >&2
  exit 1
fi
gcc -O0 -D_GNU_SOURCE -I"$AMAL" -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION \
    -o "$W/mem_layout" "$HERE/tools/mem_layout.c" -lm
echo "built $W/mem_layout"
