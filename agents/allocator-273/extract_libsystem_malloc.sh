#!/bin/bash
# Extract /usr/lib/system/libsystem_malloc.dylib (arm64e) from the iOS 27.3 (24C69)
# IPSW for iPhone14,2, directly from Apple's CDN with `ipsw dyld extract`
# (HTTP range reads, no full IPSW download).
#
# Verified 2026-12-23 (~4 s):
#   27.3   (24C69):  516,096 bytes, sha256 94db2418889c9f7f81bc31d0f9d7af590caf4ccf840d95c36392529a732c91fd
#                    libmalloc-886.60.6
#   27.3.1 (24C101): byte-identical (same sha256)
#   27.4b1 (24D5036h): 516,096 bytes, sha256 bd5cadcb0fb4e9cdf99bb6583eb539eb61dc2d88ffa6ee3b35565f0e6d848749
#                    libmalloc-886.80.3 (not analysed)
#
# Usage: ./extract_libsystem_malloc.sh [output_dir]     (default: /tmp/allocator-273/out)
set -euo pipefail

OUT=${1:-/tmp/allocator-273/out}
IPSW_TOOL=${IPSW_TOOL:-/tmp/ios-sqlite/bin/ipsw}
WORK=${WORK:-/tmp/allocator-273}
IPSW="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
EXPECTED=94db2418889c9f7f81bc31d0f9d7af590caf4ccf840d95c36392529a732c91fd

if [ ! -x "$IPSW_TOOL" ]; then
  echo "ipsw not found at $IPSW_TOOL; see Nobreak/agents/ios-sqlite/extract_libsqlite3.sh" >&2
  exit 1
fi

mkdir -p "$OUT"
"$IPSW_TOOL" dyld extract "$IPSW" /usr/lib/system/libsystem_malloc.dylib --arch arm64e -o "$OUT"

GOT=$(sha256sum "$OUT/libsystem_malloc.dylib" | cut -d' ' -f1)
echo "sha256: $GOT"
if [ "$GOT" = "$EXPECTED" ]; then
  echo "[+] OK: matches the 27.3 (24C69) libsystem_malloc.dylib (libmalloc-886.60.6) used in the report."
else
  echo "[!] unexpected sha256 (expected $EXPECTED)" >&2
  exit 1
fi

# Neighbours (optional):
#   27.3.1: https://updates.cdn-apple.com/2026FallFCS/528f0d6b-8fd5-4dbf-9ae2-d4ba944ba416/iPhone14,2_27.3.1_24C101_Restore.ipsw
#   27.4b1: https://updates.cdn-apple.com/2026WinterSeed/53988e74-0291-4f2e-89ef-ac4f9144203e/iPhone14,2_27.4_24D5036h_Restore.ipsw
