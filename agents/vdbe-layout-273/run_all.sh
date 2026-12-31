#!/bin/bash
# Re-run every check of agents/vdbe-layout-273 -> logs/run_all.txt (exit 0 if all OK).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
sh build.sh
mkdir -p logs
export LIBSQLITE=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
export LIBMALLOC=${LIBMALLOC:-/tmp/vdbe-layout-273/malloc/libsystem_malloc.dylib}
/tmp/nb-ios-venv/bin/python tools/check_layout.py > logs/run_all.txt
rc=$?
tail -5 logs/run_all.txt
echo "run_all exit=$rc"
exit $rc
