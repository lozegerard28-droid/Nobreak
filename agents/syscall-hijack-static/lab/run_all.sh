#!/bin/sh
# syscall-hijack-static — rejoue les traces labo (Linux x86_64, SQLite 3.54.0 amalgame).
# Les chemins sont fixes : /tmp/syscall-hijack-static/lab (comme dans scen.c).
# Usage : sh run_all.sh   (amalgame attendu dans /tmp/nb-sq/sqlite-amalgamation-3540000)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
AMAL=${AMAL:-/tmp/nb-sq/sqlite-amalgamation-3540000}
WORK=${WORK:-/tmp/syscall-hijack-static/lab}
mkdir -p "$WORK/logs" "$WORK/out"
cd "$WORK"
cp "$HERE/preload_log.c" "$HERE/scen.c" "$HERE/mkdb.c" "$HERE/hijack_stat.c" .
gcc -O0 -I"$AMAL" -c scen.c -o scen.o
gcc -O0 -I"$AMAL" -c mkdb.c -o mkdb.o
gcc -O0 mkdb.o "$AMAL/sqlite3.c" -I"$AMAL" -o mkdb -lpthread -ldl -lm
gcc -O0 scen.o "$AMAL/sqlite3.c" -I"$AMAL" -o scen -lpthread -ldl -lm
gcc -shared -fPIC -O1 preload_log.c -o preload_log.so -ldl
gcc -shared -fPIC -O1 hijack_stat.c -o hijack_stat.so -ldl
./mkdb
for m in selectmain attach attach27 attach25 attachnew select temp temp3 vacuum; do
  rm -f new.db out.db "logs/calls_$m.log"
  HIJ_LOG="$WORK/logs/calls_$m.log" LD_PRELOAD="$WORK/preload_log.so" ./scen "$m" 2>&1 | tail -1 || true
done
rm -f hijack.log z.db.bak
cp z.db z.db.bak
LD_PRELOAD="$WORK/hijack_stat.so" ./scen attach27 2>&1 | tail -1 || true
cp hijack.log "$WORK/logs/hijack.log"
mv z.db.bak z.db
echo "OK — traces dans $WORK/logs"
