#!/bin/sh
# Fetch extra dsc images (iOS 27.3 iPhone14,2) that BackupAgent2 may load transitively
# (list from backupd 27.3 LC_LOAD_DYLIB + usual Foundation/Security/CFNetwork closure).
U="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
OUT=/tmp/universe2/dsc
LOGS=/tmp/universe2/logs
mkdir -p "$OUT" "$LOGS"
for p in \
 /System/Library/Frameworks/CFNetwork.framework/CFNetwork \
 /System/Library/Frameworks/Security.framework/Security \
 /usr/lib/libnetwork.dylib \
 /usr/lib/liblockdown.dylib \
 /usr/lib/libmis.dylib \
 /usr/lib/libMobileGestalt.dylib \
 /System/Library/PrivateFrameworks/MobileDeviceLink.framework/MobileDeviceLink \
 /System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag \
 /System/Library/PrivateFrameworks/StreamingZip.framework/StreamingZip \
 /usr/lib/swift/libswiftCore.dylib \
 /System/Library/Frameworks/IOKit.framework/Versions/A/IOKit \
 /usr/lib/libcompression.dylib \
 /usr/lib/system/libsystem_notify.dylib \
 /usr/lib/system/libsystem_darwin.dylib \
 /usr/lib/system/libsystem_coreservices.dylib \
 /usr/lib/system/libsystem_dnssd.dylib \
 /usr/lib/system/libsystem_m.dylib \
 /usr/lib/system/libsystem_secinit.dylib \
 /System/Library/Frameworks/ImageIO.framework/ImageIO \
 /System/Library/Frameworks/CoreTelephony.framework/CoreTelephony \
 /System/Library/PrivateFrameworks/InstallCoordination.framework/InstallCoordination \
 /System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation \
 /System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration \
 /usr/lib/libarchive.2.dylib \
 /usr/lib/libcorecrypto.dylib \
 /usr/lib/libSystem.B.dylib \
 /usr/lib/system/libsystem_sandbox.dylib \
 /usr/lib/system/libsystem_networkextension.dylib \
 /usr/lib/system/libsystem_pthread.dylib \
 /System/Library/PrivateFrameworks/AppSupport.framework/AppSupport ; do
  n=$(basename "$p")
  [ -f "$OUT/$n" ] && { echo "skip $n"; continue; }
  echo "== $p"
  /tmp/ios-sqlite/bin/ipsw dyld extract "$U" "$p" --arch arm64e -o "$OUT" > "$LOGS/ex_$n.log" 2>&1 \
    && echo "ok $n $(stat -c%s "$OUT/$n" 2>/dev/null)" || echo "FAIL $n: $(tail -1 "$LOGS/ex_$n.log")"
done
echo FETCHDONE
