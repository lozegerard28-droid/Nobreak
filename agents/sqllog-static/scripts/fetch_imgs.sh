#!/bin/sh
# Extrait dans /tmp/sqllog-static/dsc les images du cache partagé 27.3 (iPhone14,2, 24C69)
# utilisées par l'agent sqllog-static : union de agents/universe2/scripts/fetch_extra.sh
# et agents/plainptr-scan/fetch_libs.sh (39 fichiers). Nécessite /tmp/ios-sqlite/bin/ipsw
# (voir agents/ios-sqlite/extract_libsqlite3.sh).
U="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
OUT=${SQLLOG_DSC:-/tmp/sqllog-static/dsc}
mkdir -p "$OUT" /tmp/sqllog-static/logs
for p in \
 /usr/lib/libsqlite3.dylib \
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
 /System/Library/PrivateFrameworks/AppSupport.framework/AppSupport \
 /usr/lib/system/libsystem_platform.dylib \
 /usr/lib/system/libsystem_c.dylib \
 /usr/lib/system/libsystem_kernel.dylib \
 /usr/lib/system/libsystem_trace.dylib \
 /usr/lib/system/libsystem_blocks.dylib \
 /usr/lib/system/libsystem_info.dylib \
 /usr/lib/system/libdispatch.dylib \
 /usr/lib/system/libxpc.dylib \
 /usr/lib/libobjc.A.dylib \
 /usr/lib/libc++.1.dylib \
 /System/Library/Frameworks/CoreFoundation.framework/CoreFoundation \
 /System/Library/Frameworks/Foundation.framework/Foundation \
 /System/Library/PrivateFrameworks/MobileBackup.framework/MobileBackup ; do
  n=$(basename "$p")
  [ -f "$OUT/$n" ] && continue
  echo "== $p"
  /tmp/ios-sqlite/bin/ipsw dyld extract "$U" "$p" --arch arm64e -o "$OUT" > "/tmp/sqllog-static/logs/ex_$n.log" 2>&1 \
    && echo "ok $n $(stat -c%s "$OUT/$n" 2>/dev/null)" || echo "FAIL $n"
done
echo FETCHDONE
