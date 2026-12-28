#!/bin/sh
# build.sh - construit les binaires du sous-agent pub145459-lab (labo Linux x86_64).
# Usage : sh build.sh     (sorties dans $WORK, defaut /tmp/pub145459-lab/work)
# Amalgames : /tmp/nb-sq/sqlite-amalgamation-{3530000,3540000,3550000}
#             (repli : telechargement sqlite.org dans $WORK).
# Aucun test iPhone (directive d367d03).  Le harnais XZone (xz_sim.c,
# xz_sim.h, patch_sim_xz.py) est une copie de agents/fts5-filter/ (vague 25),
# avec MAX_CHUNKS 2048 / MAX_RECS 800000 / HT_SIZE 2^21 (la base publique a
# plus de 100 tables) et une trace NBMERGE tailNEG ajoutee.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/pub145459-lab/work}
AMAL=${AMAL:-/tmp/nb-sq}
mkdir -p "$WORK" "$WORK/acheong08"
cd "$WORK"
if [ ! -f flags.txt ]; then
  cp "$HERE/flags.txt" flags.txt 2>/dev/null || cat > flags.txt <<'EOF'
-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0
EOF
fi
COMMON=$(cat flags.txt)
for v in 3540000 3550000; do
  if [ ! -d sq${v%0000} ]; then
    if [ -d "$AMAL/sqlite-amalgamation-$v" ]; then
      cp -r "$AMAL/sqlite-amalgamation-$v" "sq${v%0000}"
    else
      curl -sSL --max-time 240 -o "amal-$v.zip" "https://www.sqlite.org/2026/sqlite-amalgamation-$v.zip"
      unzip -q -o "amal-$v.zip"
      cp -r "sqlite-amalgamation-$v" "sq${v%0000}"
    fi
  fi
done
ASAN="-fsanitize=address -fno-omit-frame-pointer"
if [ "${REBUILD:-0}" = 1 ] || [ ! -x sqlite3_354_asan ] || [ ! -x sqlite3_354 ] \
   || [ ! -x sqlite3_355_asan ] || [ ! -x ro_vac ] || [ ! -x ro_vac_asan ] \
   || [ ! -x ro_vac_355_asan ] || [ ! -x sim_pub ]; then
  ( gcc -O1 -g $COMMON -o sqlite3_354 sq354/sqlite3.c sq354/shell.c -lm ) &
  ( gcc -O1 -g $ASAN $COMMON -o sqlite3_354_asan sq354/sqlite3.c sq354/shell.c -lm ) &
  ( gcc -O1 -g $ASAN $COMMON -o sqlite3_355_asan sq355/sqlite3.c sq355/shell.c -lm ) &
  ( gcc -O1 -g $COMMON -I sq354 -o ro_vac "$HERE/ro_vac.c" sq354/sqlite3.c -lm ) &
  ( gcc -O1 -g $ASAN $COMMON -I sq354 -o ro_vac_asan "$HERE/ro_vac.c" sq354/sqlite3.c -lm ) &
  ( gcc -O1 -g $ASAN $COMMON -I sq355 -o ro_vac_355_asan "$HERE/ro_vac.c" sq355/sqlite3.c -lm ) &
  wait
  python3 "$HERE/patch_sim_xz.py" sq354/sqlite3.c sqlite3_xz.c > /dev/null
  gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE" -I sq354 \
      $COMMON -o sim_pub "$HERE/sim_pub.c" sqlite3_xz.c "$HERE/xz_sim.c" \
      -lpthread -ldl -lm
fi
# minimal upstream-test DB (17ca6256 test 10.0)
rm -f min10.db
"$WORK/sqlite3_354" min10.db < "$HERE/pocs/min10.sql" > /dev/null 2>&1 || true
[ -s min10.db ] || { echo "min10.db build failed"; exit 1; }
# public repository (read-only clone; 4.5 MB)
if [ ! -f acheong08/repo/artifacts/db_final_dlopen.db ]; then
  ( cd acheong08 && git clone -q --depth 1 https://github.com/acheong08/CVE-2026-145459 repo ) \
    || echo "WARN: clone of acheong08/CVE-2026-145459 failed (public-DB experiments will be skipped)"
fi
echo "built in $WORK: sqlite3_354 sqlite3_354_asan sqlite3_355_asan ro_vac ro_vac_asan ro_vac_355_asan sim_pub min10.db"
