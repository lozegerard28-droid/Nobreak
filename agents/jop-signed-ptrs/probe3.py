#!/usr/bin/env python3
import struct, sys, os, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
for a in (0x19e7bdf68, 0x19e845a30, 0x19e814640, 0x19e8167a8):
    st, en = img.func_start(a), img.func_end(a)
    ins = img.dis_stream(st, en)
    print("\n== func 0x%x..0x%x (%d insns) call at 0x%x ==" % (st, en, len(ins), a))
    # print 16 insns before call and 4 after
    idx = [i for i,(va,m,o) in enumerate(ins) if va == a]
    if idx:
        i = idx[0]
        for va,m,o in ins[max(0,i-14):i+5]:
            print("   0x%x: %s %s" % (va,m,o))
    # direct calls inside the function -> names via exports or strings? just list
    calls = [o for va,m,o in ins if m == "bl"]
    print("   direct bl targets:", calls[:12])
