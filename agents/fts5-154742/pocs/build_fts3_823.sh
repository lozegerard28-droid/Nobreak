#!/bin/sh
# Build base_823.db (FTS4 table t (page_size 4096), one level-0 segment) and
# the forged DB fts3_823.db (needs ~2.15 GB of free space, big sparse-free file:
# the overflow chain is written in full so that sqlite3_blob_read() succeeds).
# Lab only (no device).  Usage: build_fts3_823.sh <workdir>
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${1:-/tmp/fts5-154742/work}
SQLITE=${SQLITE353_PG:-/tmp/fts5-154742/bin/sqlite3_353_pg}
mkdir -p "$W"
rm -f "$W/base_823.db" "$W/fts3_823.db"
"$SQLITE" "$W/base_823.db" >/dev/null <<'SQL'
CREATE VIRTUAL TABLE t USING fts4(a);
INSERT INTO t(a) VALUES('0');
SQL
python3 "$HERE/../tools/build_fts3_823.py" "$W/base_823.db" "$W/fts3_823.db"
ls -l "$W/fts3_823.db"
