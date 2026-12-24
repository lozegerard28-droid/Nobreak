#!/usr/bin/env python3
import sys, os, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
for a in (0x19e803e18, 0x19e913078, 0x19e8e23f4, 0x19e8e29cc, 0x19e8e251c, 0x19e836000, 0x19e8e44f0):
    st, en = img.func_start(a), img.func_end(a)
    if st is None or st > a: st = a
    ins = img.dis_stream(st, min(en, st + 0x100) if a in (0x19e803e18,0x19e913078,0x19e8e23f4,0x19e8e29cc,0x19e8e251c,0x19e836000) else en)
    print("\n== 0x%x (func 0x%x..0x%x) ==" % (a, st, en))
    for i, (va, mn, op) in enumerate(ins):
        if i > 60: break
        print("   0x%x: %s %s" % (va, mn, op))
