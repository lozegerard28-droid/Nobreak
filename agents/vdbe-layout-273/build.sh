#!/bin/bash
# vdbe-layout-273 : prepare the shared tools (static analysis only, no device).
# Needs: /tmp/nb-ios-venv (capstone 5.0.7 + lief 1.0.0), /tmp/nb/ios/libsqlite3.dylib.
# Optional: /tmp/vdbe-layout-273/malloc/libsystem_malloc.dylib (XZone size checks).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
WORK=${WORK:-/tmp/vdbe-layout-273}
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}

mkdir -p "$WORK" "$HERE/logs"
if [ ! -x "$PY" ]; then
  echo "[!] python venv (capstone+lief) not found: $PY" >&2
  echo "    python3 -m venv /tmp/nb-ios-venv && /tmp/nb-ios-venv/bin/pip install -q capstone==5.0.7 lief==1.0.0" >&2
  exit 1
fi
if [ ! -f "$LIB" ]; then
  echo "[*] extracting libsqlite3.dylib from the 27.3 IPSW (ipsw dyld extract)..."
  mkdir -p "$(dirname "$LIB")"
  bash "$REPO/agents/ios-sqlite/extract_libsqlite3.sh" "$(dirname "$LIB")"
fi
if [ ! -f "$WORK/malloc/libsystem_malloc.dylib" ]; then
  if [ -x /tmp/ios-sqlite/bin/ipsw ]; then
    echo "[*] extracting libsystem_malloc.dylib (optional XZone checks)..."
    IPSW_TOOL=/tmp/ios-sqlite/bin/ipsw WORK="$WORK/malloc-work" \
      bash "$REPO/agents/allocator-273/extract_libsystem_malloc.sh" "$WORK/malloc" \
      || echo "[!] optional malloc extraction failed; section H will be skipped"
  else
    echo "[i] /tmp/ios-sqlite/bin/ipsw absent: section H (libsystem_malloc) will be skipped"
  fi
fi
echo "[+] ready: $LIB"
