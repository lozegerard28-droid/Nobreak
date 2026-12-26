#!/bin/sh
# fetch_images.sh - download (remote range extraction) the dsc images that own the
# 4 339 portable PAC-signed targets (iOS 27.3 iPhone14,2 24C69), into /tmp/step3-scan/dsc.
# Static analysis only (no device). Uses ipsw 3.1.763.
U="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
IPSW=/tmp/ios-sqlite/bin/ipsw
OUT=/tmp/step3-scan/dsc
LOGS=/tmp/step3-scan/logs
mkdir -p "$OUT" "$LOGS"
[ -f "$OUT/libsqlite3.dylib" ] || cp /tmp/nb-ios-sqlite/out/libsqlite3.dylib "$OUT/" 2>/dev/null
fetch_one() {
  p="$1"; n=$(basename "$p")
  [ -s "$OUT/$n" ] && { echo "skip $n"; return; }
  "$IPSW" dyld extract "$U" "$p" --arch arm64e -o "$OUT" > "$LOGS/ex_$n.log" 2>&1 \
    && echo "ok $n $(stat -c%s "$OUT/$n" 2>/dev/null)" || echo "FAIL $n: $(tail -1 "$LOGS/ex_$n.log")"
}
LIST="
/usr/lib/libMobileGestalt.dylib
/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation
/System/Library/Frameworks/Security.framework/Security
/usr/lib/system/libcorecrypto.dylib
/usr/lib/system/libsystem_info.dylib
/System/Library/Frameworks/ImageIO.framework/ImageIO
/System/Library/Frameworks/Foundation.framework/Foundation
/System/Library/Frameworks/CFNetwork.framework/CFNetwork
/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit
/usr/lib/system/libsystem_malloc.dylib
/usr/lib/system/libdispatch.dylib
/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration
/usr/lib/system/libsystem_c.dylib
/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony
/usr/lib/system/libsystem_platform.dylib
/usr/lib/system/libsystem_kernel.dylib
/usr/lib/system/libsystem_trace.dylib
/System/Library/PrivateFrameworks/AppSupport.framework/AppSupport
/usr/lib/system/libxpc.dylib
/usr/lib/system/libsystem_darwin.dylib
/usr/lib/swift/libswiftCore.dylib
/usr/lib/libobjc.A.dylib
/System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation
/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag
/usr/lib/system/libsystem_pthread.dylib
/usr/lib/libmis.dylib
/usr/lib/system/libsystem_coreservices.dylib
"
for p in $LIST; do
  n=$(basename "$p")
  if [ ! -s "$OUT/$n" ]; then
    fetch_one "$p" &
    while [ "$(jobs -r | wc -l)" -ge 3 ]; do sleep 1; done
  fi
done
wait
echo FETCHDONE
ls -la "$OUT" | awk '{print $5, $9}'
