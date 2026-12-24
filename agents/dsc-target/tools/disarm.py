#!/usr/bin/env python3
import re, sys, bisect, struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA
PATH="/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
data=open(PATH,"rb").read()
TEXT_VA=0x19e790998; TEXT_OFF=0x998; TEXT_SIZE=0x1a0010
def uleb(d,p):
    r=s=0
    while True:
        b=d[p]; p+=1; r|=(b&0x7f)<<s
        if not b&0x80: return r,p
        s+=7
ncmds=struct.unpack_from("<I",data,16)[0]; off=32; fs=None
for _ in range(ncmds):
    cmd,cmdsize=struct.unpack_from("<II",data,off)
    if cmd==0x26: fs=struct.unpack_from("<II",data,off+8)
    off+=cmdsize
raw=data[fs[0]:fs[0]+fs[1]]; starts=[]; cur=0x19e790000; p=0
while p<len(raw):
    v,p=uleb(raw,p)
    if v==0: break
    cur+=v; starts.append(cur)
def fstart(va):
    i=bisect.bisect_right(starts,va)-1
    return starts[i] if i>=0 else None
def fend(va):
    i=bisect.bisect_right(starts,va)
    return starts[i] if i<len(starts) else TEXT_VA+TEXT_SIZE
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
def dis(va, endva):
    insns=list(md.disasm(data[TEXT_OFF+va-TEXT_VA:TEXT_OFF+endva-TEXT_VA], va))
    pages={}
    out=[]
    for ins in insns:
        mn,ops=ins.mnemonic,ins.op_str
        note=""
        if mn=="adrp":
            m=re.match(r"(x\d+), #(0x[0-9a-f]+)",ops)
            if m: pages[m.group(1)]=int(m.group(2),16)
        else:
            mm=re.search(r"\[(x\d+)(?:, #(0x[0-9a-f]+))?\]",ops)
            if mm and mm.group(1) in pages:
                t=pages[mm.group(1)]+(int(mm.group(2),16) if mm.group(2) else 0)
                note=" -> %#x"%t
            else:
                m2=re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+)$",ops)
                if m2 and mn=="add" and m2.group(2) in pages:
                    t=pages[m2.group(2)]+int(m2.group(3),16)
                    note=" -> %#x"%t
        out.append("%#x: %-8s %-40s%s"%(ins.address,mn,ops,note))
    return out
if __name__=="__main__":
    va=int(sys.argv[1],16)
    if len(sys.argv)>2 and sys.argv[2]=="func":
        st=fstart(va); en=fend(va)
        print("; func %#x..%#x"%(st,en))
        print("\n".join(dis(st,en)))
    else:
        n=int(sys.argv[2]) if len(sys.argv)>2 else 40
        print("\n".join(dis(va,va+4*n)))
