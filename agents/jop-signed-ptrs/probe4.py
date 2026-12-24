#!/usr/bin/env python3
import struct, sys, os, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
def show_refs(va, lo=None, hi=None):
    lo = lo or img.func_start(va); hi = hi or img.func_end(va)
    ins = img.dis_stream(lo, hi)
    print("\n== refs in 0x%x..0x%x ==" % (lo, hi))
    for iva, txt, ref in img.annotate(ins):
        if ref is not None and ref not in (0,):
            lab = img.strings.get(next((k for k,v in img.strings.items() if v == ref), ""), None)
            nm = None
            for k,v in img.strings.items():
                if v == ref: nm = k; break
            if nm is None and ref in img.starts: nm = "FUNC 0x%x" % ref
            if nm is None and img.va_to_off(ref) is None: nm = "EXT 0x%x" % ref
            if nm:
                print("   0x%x: %s -> %s" % (iva, txt, nm[:90]))
show_refs(0x19e7bde10)
show_refs(0x19e845974)
print("\ncallers(0x19e7bde10):", [hex(c[0]) for c in img.callers(0x19e7bde10, 30)])
print("callers(0x19e845974):", [hex(c[0]) for c in img.callers(0x19e845974, 30)])
# symbols? find nearest exports
for t in (0x1a00cf000, 0x1a00cf690, 0x19e845974, 0x19e7bde10):
    print("0x%x mapped=%s" % (t, img.va_to_off(t) is not None))
