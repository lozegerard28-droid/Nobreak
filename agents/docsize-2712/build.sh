#!/bin/sh
# docsize-2712 (wave 26) - builds the lab binaries (Linux x86_64, SQLite 3.53.0 /
# 3.54.0 / 3.55.0 amalgamations, options close to Apple).  Lab only: no device test
# (COM.md d367d03).
#   $WORK/bin/sqlite3_{353,354,355}_asan   CLIs with AddressSanitizer
#   $WORK/bin/sqlite3_{353,355}            CLIs without ASan
#   $WORK/bin/oracle_{353,354,355}         oracle.c harness (non-ASan)
#   $WORK/bin/oracle_{353,354,355}_asan    oracle.c harness (ASan)
#   $WORK/bin/sim_{353,355}_asan           src/probe/vacuum_probe.c (READONLY + VACUUM INTO)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
W=${WORK:-/tmp/docsize-2712}
B=$W/bin
S=${AMAL_DIR:-/tmp/nb-sq}
COMMON="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
ASAN="-fsanitize=address -fno-omit-frame-pointer"
mkdir -p "$B"
D353=$S/sqlite-amalgamation-3530000
D354=$S/sqlite-amalgamation-3540000
D355=$S/sqlite-amalgamation-3550000
for v in 353 354 355; do
  eval D=\$D$v
  gcc $COMMON $ASAN -o "$B/sqlite3_${v}_asan" "$D/sqlite3.c" "$D/shell.c" -lm
  gcc $COMMON -I"$D" -o "$B/oracle_${v}" "$HERE/tools/oracle.c" "$D/sqlite3.c" -lm -lpthread -ldl
  gcc $COMMON $ASAN -I"$D" -o "$B/oracle_${v}_asan" "$HERE/tools/oracle.c" "$D/sqlite3.c" -lm -lpthread -ldl
done
gcc $COMMON -o "$B/sqlite3_353" "$D353/sqlite3.c" "$D353/shell.c" -lm
gcc $COMMON -o "$B/sqlite3_355" "$D355/sqlite3.c" "$D355/shell.c" -lm
gcc $COMMON $ASAN -I"$D353" -o "$B/sim_353_asan" "$REPO/src/probe/vacuum_probe.c" "$D353/sqlite3.c" -lm -lpthread -ldl
gcc $COMMON $ASAN -I"$D355" -o "$B/sim_355_asan" "$REPO/src/probe/vacuum_probe.c" "$D355/sqlite3.c" -lm -lpthread -ldl
echo "built in $B:"
ls "$B"
