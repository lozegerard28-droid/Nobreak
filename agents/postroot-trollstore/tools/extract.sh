#!/bin/bash
# Re-extract the iOS 27.3 (24C69, iPhone14,2) binaries used by postroot-trollstore.
# Usage: bash tools/extract.sh [outdir]      (default: /tmp/postroot-trollstore)
# Needs /tmp/ios-sqlite/bin/ipsw (v3.1.763) and network (ranged HTTP, a few MB).
# Nothing extracted is stored in the repository (Apple binaries).
set -euo pipefail
OUT=${1:-/tmp/postroot-trollstore}
IPSW="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
IPSW_BIN=${IPSW_BIN:-/tmp/ios-sqlite/bin/ipsw}
mkdir -p "$OUT/ios" "$OUT/rootfs"
for p in /usr/lib/libmis.dylib \
         /System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation \
         /System/Library/PrivateFrameworks/InstalledContentLibrary.framework/InstalledContentLibrary \
         /System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager; do
  [ -s "$OUT/ios/$(basename "$p")" ] && continue
  "$IPSW_BIN" dyld extract "$IPSW" "$p" --arch arm64e -o "$OUT/ios"
done
if [ ! -s "$OUT/rootfs/24C69__iPhone14,2/usr/libexec/installd" ]; then
  "$IPSW_BIN" extract --remote --files --ranged --pattern '^/usr/libexec/installd$' "$IPSW" -o "$OUT/rootfs"
fi
echo "extract done: $OUT"
