#!/usr/bin/env python3
import sys, os, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
for a in (0x19e90e60c, 0x19e90e8a0, 0x19e9135e8, 0x19e8e6744, 0x19e8e6834):
    st, en = img.func_start(a), img.func_end(a)
    if st is None or st > a: st = a
    ins = img.dis_stream(st, min(en, st+0x60))
    print("\n== 0x%x (func 0x%x..0x%x) ==" % (a, st, en))
    for va, mn, op in ins[:22]:
        print("   0x%x: %s %s" % (va, mn, op))
# find which module table starts before 0x1e4154900: dump first qword of candidate tables
import struct
data = img.data
for va in (0x1e4154830, 0x1e41548a8, 0x1e41548b0, 0x1e41548c0, 0x1e41548d0, 0x1e41548e0, 0x1e41548f0, 0x1e4154900, 0x1e41549c0, 0x1e4154ac0, 0x1e4154ae0):
    off = img.va_to_off(va)
    if off is None: continue
    q = struct.unpack_from("<QQQQ", data, off)
    print("0x%x: %s" % (va, " ".join("%016x" % x for x in q)))
