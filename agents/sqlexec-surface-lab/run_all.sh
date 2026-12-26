#!/bin/sh
# sqlexec-surface-lab: replay the whole experiment (lab only, Linux x86_64).
#   WORK=/tmp/sqlexec-surface-lab sh build.sh   # first time (~1 min; needs /tmp/nb-sq/sqlite-amalgamation-3540000)
#   sh run_all.sh                                # ~2 min: 46 SQL probes + ATTACH/read + extras
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/sqlexec-surface-lab}
mkdir -p logs out
# input DB files used by the probes
python3 - <<'EOF'
import sqlite3, os
for p in ['/tmp/sqx1.db', '/tmp/s1.db']:
    if os.path.exists(p):
        os.remove(p)
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE q(v)")
    c.execute("INSERT INTO q VALUES('hello')")
    c.commit()
    c.close()
for p in ['/tmp/x', '/tmp/sqx2.db']:
    if os.path.exists(p):
        os.remove(p)
EOF
python3 check_all.py
echo "run_all: done"
