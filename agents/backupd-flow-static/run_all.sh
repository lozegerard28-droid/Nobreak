#!/bin/sh
# Rejoue les 3 scans statiques (BackupAgent2 27.3 / 24C69) et verifie les sites cles.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
BIN="$REPO/../lab/plists/24C69__iPhone14,2/usr/libexec/BackupAgent2"
export BA2_FIXUPS=${BA2_FIXUPS:-/tmp/backupd-flow-static/fixups_backupagent2.txt}
if [ ! -f "$BA2_FIXUPS" ]; then
  mkdir -p "$(dirname "$BA2_FIXUPS")"
  /tmp/ios-sqlite/bin/ipsw macho info "$BIN" --fixups > "$BA2_FIXUPS"
fi
PY=/tmp/nb-ios-venv/bin/python
$PY "$HERE/scripts/scan.py" > /dev/null
$PY "$HERE/scripts/scan2.py" > /dev/null
$PY "$HERE/scripts/scan3.py" > /dev/null
grep -q "caller 0x10001d898 (fileHandleWithPath:flags:mode:error:) at 0x10001dbc4" "$HERE/out/flow_callers3.txt"
grep -q "caller 0x10001d6bc (_compactSQLiteDatabaseAtPath:file:error:) at 0x10001d7bc" "$HERE/out/flow_callers3.txt"
grep -q "caller 0x10001d6bc (_compactSQLiteDatabaseAtPath:file:error:) at 0x10001d80c" "$HERE/out/flow_callers3.txt"
grep -q "caller 0x10001d898 (fileHandleWithPath:flags:mode:error:) at 0x10001dc3c" "$HERE/out/flow_callers.txt"
grep -q "caller 0x10001d898 (fileHandleWithPath:flags:mode:error:) at 0x10001debc" "$HERE/out/flow_callers.txt"
grep -q "at 0x10001de20" "$HERE/out/flow_callers3.txt"
grep -q "0x10009e000 -> objc:removeSQLiteFileAtPath:error:" "$HERE/out/flow_callers2.txt"
echo "run_all OK"
