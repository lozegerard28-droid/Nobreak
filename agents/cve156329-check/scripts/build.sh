#!/bin/sh
# Construit vac_test 3.54.0 et 3.55.0 (amalgames dans /tmp/nb-sq)
set -e
W=${WORK:-/tmp/cve156329-check}
mkdir -p "$W"
for V in 3540000 3550000; do
  SRC=/tmp/nb-sq/sqlite-amalgamation-$V/sqlite3.c
  [ -f "$SRC" ] || { echo "missing $SRC"; exit 1; }
  gcc -O2 -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -I"/tmp/nb-sq/sqlite-amalgamation-$V" \
      -o "$W/vac_$V" vac_test.c "$SRC" -ldl -lpthread 2>&1 | tail -3
  echo "built $W/vac_$V"
done
