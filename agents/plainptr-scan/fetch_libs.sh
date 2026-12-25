#!/bin/sh
U="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
for p in \
 /usr/lib/system/libsystem_platform.dylib \
 /usr/lib/system/libsystem_pthread.dylib \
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
  [ -f "dsc/$n" ] && { echo "skip $n"; continue; }
  echo "== $p"
  /tmp/ios-sqlite/bin/ipsw dyld extract "$U" "$p" --arch arm64e -o dsc > "logs/ex_$n.log" 2>&1 && echo "ok $n $(stat -c%s dsc/$n 2>/dev/null)" || echo "FAIL $n: $(tail -1 logs/ex_$n.log)"
done
echo FETCHDONE
