#!/bin/sh
# Extrait les 38 images du dsc iPhone14,2 iOS 27.3 (24C69) utilisees par xlog3
# (cibles signees portables des 4 339 du scan universe2). Sortie : /tmp/xlog3/dsc
# Usage : sh scripts/fetch_imgs.sh [chemin ...]   (sans argument : la liste complete)
# Necessite /tmp/ios-sqlite/bin/ipsw (voir agents/ios-sqlite/extract_libsqlite3.sh).
U="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
IPSW=/tmp/ios-sqlite/bin/ipsw
OUT=/tmp/xlog3/dsc; LOGS=/tmp/xlog3/logs
mkdir -p "$OUT" "$LOGS"
if [ $# -eq 0 ]; then
  set -- \
    /usr/lib/system/libsystem_c.dylib /usr/lib/system/libsystem_kernel.dylib \
    /usr/lib/system/libsystem_platform.dylib /usr/lib/system/libsystem_malloc.dylib \
    /usr/lib/system/libsystem_pthread.dylib /usr/lib/system/libsystem_darwin.dylib \
    /usr/lib/system/libsystem_trace.dylib /usr/lib/system/libsystem_info.dylib \
    /usr/lib/system/libsystem_coreservices.dylib /usr/lib/system/libsystem_dnssd.dylib \
    /usr/lib/system/libsystem_notify.dylib /usr/lib/system/libsystem_networkextension.dylib \
    /usr/lib/system/libsystem_sandbox.dylib /usr/lib/libSystem.B.dylib \
    /usr/lib/libdispatch.dylib /usr/lib/libxpc.dylib /usr/lib/libmis.dylib \
    /usr/lib/libcompression.dylib /usr/lib/libarchive.2.dylib /usr/lib/libobjc.A.dylib \
    /usr/lib/liblockdown.dylib /usr/lib/libMobileGestalt.dylib /usr/lib/libcorecrypto.dylib \
    /usr/lib/libswiftCore.dylib \
    /System/Library/PrivateFrameworks/InstallCoordination.framework/InstallCoordination \
    /System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation \
    /System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag \
    /System/Library/PrivateFrameworks/MobileDeviceLink.framework/MobileDeviceLink \
    /System/Library/PrivateFrameworks/StreamingZip.framework/StreamingZip \
    /System/Library/PrivateFrameworks/AppSupport.framework/AppSupport \
    /System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration \
    /System/Library/Frameworks/CoreTelephony.framework/CoreTelephony \
    /System/Library/Frameworks/CoreFoundation.framework/CoreFoundation \
    /System/Library/Frameworks/Foundation.framework/Foundation \
    /System/Library/Frameworks/IOKit.framework/Versions/A/IOKit \
    /System/Library/Frameworks/ImageIO.framework/ImageIO \
    /System/Library/Frameworks/Security.framework/Security \
    /System/Library/Frameworks/CFNetwork.framework/CFNetwork
fi
for p in "$@"; do
  n=$(basename "$p")
  [ -s "$OUT/$n" ] && { echo "skip $n"; continue; }
  "$IPSW" dyld extract "$U" "$p" --arch arm64e -o "$OUT" >"$LOGS/$n.log" 2>&1 && echo "ok $n" || echo "FAIL $n"
done
