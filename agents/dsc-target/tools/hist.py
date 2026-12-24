from capstone import *
import struct, collections
data=open("/tmp/nb-ios-sqlite/out/libsqlite3.dylib","rb").read()
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
h=collections.Counter()
for ins in md.disasm(data[0x998:0x998+0x1a0010],0x19e790998):
    m=ins.mnemonic
    if m.startswith("b") and m not in ("bic","bfi","bfxil","bic") and not m.startswith("bti"): h[m]+=1
    if m.startswith("ret") or m in ("blr","br"): h[m]+=1
print({k:v for k,v in sorted(h.items(), key=lambda x:-x[1])[:14]})
