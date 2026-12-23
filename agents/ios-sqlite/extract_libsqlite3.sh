#!/bin/bash
# Extract /usr/lib/libsqlite3.dylib (arm64e) from the iOS 27.3 (24C69) IPSW for iPhone14,2
# without downloading the IPSW: `ipsw dyld extract <URL> <DYLIB>` reads the needed
# dyld shared cache ranges over HTTP.
#
# Tested 2026-12-23: ~1 min, output 1,937,408 bytes,
# sha256 9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e
#
# Usage: ./extract_libsqlite3.sh [output_dir]     (default: /tmp/ios-sqlite/out)
set -euo pipefail

OUT=${1:-/tmp/ios-sqlite/out}
WORK=/tmp/ios-sqlite
IPSW="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
IPSW_TOOL_VERSION=v3.1.763
EXPECTED=9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e

mkdir -p "$WORK/bin" "$OUT"
if [ ! -x "$WORK/bin/ipsw" ]; then
  echo "[*] downloading ipsw $IPSW_TOOL_VERSION (linux x86_64)..."
  curl -sSL --max-time 240 -o "$WORK/ipsw.tar.gz" \
    "https://github.com/blacktop/ipsw/releases/download/${IPSW_TOOL_VERSION}/ipsw_${IPSW_TOOL_VERSION#v}_linux_x86_64.tar.gz"
  tar xzf "$WORK/ipsw.tar.gz" -C "$WORK/bin"
fi

echo "[*] extracting /usr/lib/libsqlite3.dylib (arm64e) from 27.3 (24C69)..."
"$WORK/bin/ipsw" dyld extract "$IPSW" /usr/lib/libsqlite3.dylib --arch arm64e -o "$OUT"

GOT=$(sha256sum "$OUT/libsqlite3.dylib" | cut -d' ' -f1)
echo "[*] sha256: $GOT"
if [ "$GOT" = "$EXPECTED" ]; then
  echo "[+] OK: matches the 27.3 (24C69) libsqlite3.dylib used in the report."
else
  echo "[!] unexpected sha256 (expected $EXPECTED)" >&2
  exit 1
fi

# Same command for the two neighbours used for comparison:
#   27.3.1 (24C101): https://updates.cdn-apple.com/2026FallFCS/528f0d6b-8fd5-4dbf-9ae2-d4ba944ba416/iPhone14,2_27.3.1_24C101_Restore.ipsw
#       -> byte-identical (same sha256 9e269802...)
#   27.4 beta 1 (24D5036h): https://updates.cdn-apple.com/2026WinterSeed/53988e74-0291-4f2e-89ef-ac4f9144203e/iPhone14,2_27.4_24D5036h_Restore.ipsw
#       -> same size/version/source id, different sha256 (base shifted +0x1000000; not analysed)
