#!/bin/sh
# postroot-trollstore - re-run the static checks (no device; directive d367d03).
# Usage: sh run_all.sh [--no-bins]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$HERE/logs"
mkdir -p "$OUT"
PY=${PY:-/tmp/nb-ios-venv/bin/python}
[ -x "$PY" ] || PY=python3
EXTRACT=${EXTRACT_DIR:-/tmp/postroot-trollstore}
export EXTRACT_DIR="$EXTRACT"

if [ "${1:-}" != "--no-bins" ]; then
  if [ ! -f "$EXTRACT/ios/InstalledContentLibrary" ] || [ ! -f "$EXTRACT/ios/libmis.dylib" ] \
     || [ ! -f "$EXTRACT/ios/MobileInstallation" ] || [ ! -f "$EXTRACT/rootfs/24C69__iPhone14,2/usr/libexec/installd" ]; then
    if [ -x /tmp/ios-sqlite/bin/ipsw ]; then
      echo "[*] extracted binaries missing: running tools/extract.sh (needs network)..."
      bash "$HERE/tools/extract.sh" "$EXTRACT" > "$OUT/extract.txt" 2>&1 || {
        echo "extract failed:"; tail -5 "$OUT/extract.txt"; exit 1; }
    else
      echo "[!] no extracted binaries and no /tmp/ios-sqlite/bin/ipsw; cannot run binary checks"
      exit 1
    fi
  fi
fi

"$PY" "$HERE/tools/checks.py" "$@" > "$OUT/run_all.txt" 2>&1
rc=$?
cat "$OUT/run_all.txt"
"$PY" "$HERE/tools/evidence.py" > "$OUT/evidence_27.3.txt" 2>&1 || true
exit $rc
