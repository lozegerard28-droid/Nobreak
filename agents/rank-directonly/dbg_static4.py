import struct
from capstone import *
data=open('/tmp/nb-ios-sqlite/out/libsqlite3.dylib','rb').read()
text_va=0x19e790998; text_off=0x998; text_sz=0x1a0010
W=list(struct.unpack_from(f"<{text_sz//4}I", data, text_off))
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
def blt(va):
    i=(va-text_va)//4; w=W[i]
    if (w & 0xFC000000)==0x94000000:
        imm=w & 0x3ffffff
        if imm & (1<<25): imm-=(1<<26)
        return va+imm*4
    return None
# function containing xref 0x19e8e42c0 (parse error in rank function)
def prev_pro(va):
    i=(va-text_va)//4
    if i<0 or i>=len(W): return None
    for j in range(i, max(0,i-2048), -1):
        if W[j] in (0xD503237F, 0xD503233F): return text_va+4*j
    return None
print("parse-rank fn start:", hex(prev_pro(0x19e8e42c0) or 0))
for start,end,label in ((0x19e8f095c,0x19e8f0b20,"f2"),(0x19e8e4840,0x19e8e52cc,"f1")):
    bls=[]
    for a in range(start,end,4):
        t=blt(a)
        if t: bls.append((a,t))
    print(f"--- {label} BLs:")
    for a,t in bls: print(f"   {a:#x} -> {t:#x} (fn~{hex(prev_pro(t) or 0)})")
print("=== disasm f2 head ===")
for a in range(0x19e8f095c, 0x19e8f095c+60*4, 4):
    i=(a-text_va)//4
    for ins in md.disasm(struct.pack("<I", W[i]), a):
        print(f"{a:#x}: {ins.mnemonic} {ins.op_str}")
