#!/bin/sh
# sqllog-static — rejoue l'analyse statique du hook xSqllog (libsqlite3 iOS 27.3, 9e269802…).
# Prérequis : /tmp/nb-ios-sqlite/out/libsqlite3.dylib, /tmp/nb-ios-venv (capstone+lief),
#             /tmp/sqllog-static/dsc (créé par scripts/fetch_imgs.sh si absent).
set -e
cd "$(dirname "$0")"
PY=${PY:-/tmp/nb-ios-venv/bin/python}
[ -d "${SQLLOG_DSC:-/tmp/sqllog-static/dsc}" ] || sh scripts/fetch_imgs.sh
$PY scripts/check_sqllog.py > out/check_sqllog.txt
$PY scripts/scan_sqllog.py > out/scan_sqllog.log
cat out/scan_sqllog.log
echo "sqllog-static run_all OK"
