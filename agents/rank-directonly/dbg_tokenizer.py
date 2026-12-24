import struct
from capstone import *
data=open('/tmp/nb-ios-sqlite/out/libsqlite3.dylib','rb').read()
text_va=0x19e790998; text_off=0x998; text_sz=0x1a0010
base=0x19e790000
W=list(struct.unpack_from(f"<{text_sz//4}I", data, text_off))
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
def dis(a0, a1):
    for a in range(a0, a1, 4):
        i=(a-text_va)//4
        if i<0 or i>=len(W): break
        for ins in md.disasm(struct.pack("<I", W[i]), a):
            print(f"{a:#x}: {ins.mnemonic} {ins.op_str}")
# locate adrp+add refs to VA 0x19e9427b5 inside 0x19e8c6978..+0x900
tgt=0x19e9427b5
a=0x19e8c6978; end=a+0x900
regs={}
for x in range(a,end,4):
    i=(x-text_va)//4; w=W[i]
    if (w & 0x9F000000)==0x90000000:
        immlo=(w>>29)&3; immhi=(w>>5)&0x7ffff; imm=(immhi<<2)|immlo
        if imm & (1<<20): imm-=(1<<21)
        regs[w&31]=((x & ~0xfff)+(imm<<12), x)
    elif (w & 0x7F800000)==0x11000000:
        rn=(w>>5)&31; imm12=(w>>10)&0xfff; sh=(w>>22)&1
        if sh: imm12<<=12
        if rn in regs and x-regs[rn][1]<=16 and regs[rn][0]+imm12==tgt:
            print("xref to bound-parameters string @", hex(x))
            dis(x-0x60, x+0x40)
# dump start of fts3TokenizerFunc (first 40 insns)
print("=== fts3TokenizerFunc head ===")
dis(0x19e8c6978, 0x19e8c6978+45*4)
