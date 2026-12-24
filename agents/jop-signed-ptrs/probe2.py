#!/usr/bin/env python3
import struct, sys, os, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
data = img.data
def dumpq(va, n):
    off = img.va_to_off(va)
    for i in range(n):
        q = struct.unpack_from("<Q", data, off + 8*i)[0]
        auth=(q>>63)&1; bind=(q>>62)&1; key=(q>>49)&3; ad=(q>>48)&1; div=(q>>32)&0xffff; tgt=0x180000000+(q&0xffffffff)
        print("  0x%x: %016x auth=%d bind=%d key=%d addrdiv=%d div=0x%x tgt=0x%x" % (va+8*i, q, auth, bind, key, ad, div, tgt))
print("io_methods table @0x1e41540b0:"); dumpq(0x1e41540b0, 8)
print("io_methods table @0x1e4153a38:"); dumpq(0x1e4153a38, 8)
print("ftspointer? 0x1e41539c0..0x1e4153a60:"); dumpq(0x1e41539c0, 12)
# function around 0x19e7bdf68
st = img.func_start(0x19e7bdf68); en = img.func_end(0x19e7bdf68)
print("\nfunc 0x%x..0x%x" % (st, en))
for ins in img.dis_stream(st, en):
    print("  0x%x: %s %s" % ins)
