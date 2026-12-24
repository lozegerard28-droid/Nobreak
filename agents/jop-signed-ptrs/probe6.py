#!/usr/bin/env python3
import sys, os
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
for a in (0x19e8e683c, 0x19e8e6b28, 0x19e8e67bc, 0x19e9080dc, 0x19e8c7e20, 0x19e90658c):
    st, en = img.func_start(a), img.func_end(a)
    ins = img.dis_stream(st, en)
    print("\n== %x (%d insns) ==" % (a, len(ins)))
    for va, mn, op in ins[:64]:
        print("   0x%x: %s %s" % (va, mn, op))
