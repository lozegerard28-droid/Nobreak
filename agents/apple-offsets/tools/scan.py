#!/usr/bin/env python3
import struct, sys, re
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA
PATH="/tmp/apple-offsets/libsqlite3.dylib"
data=open(PATH,"rb").read()
TEXT_VA=0x19e790998; TEXT_OFF=0x998; TEXT_SIZE=0x1a0010
SEG=[(0x19e790000,0x1bc000,0,0x1bc000),(0x1e0d43ae0,0x4000,0x1bc000,0x4000),(0x1e41539d8,0x4000,0x1c0000,0x4000),(0x1ef3aaa80,0x4000,0x1c4000,0x4000),(0x1eba97e00,0x4000,0x1c8000,0x4000),(0x1edec1b00,0x4258,0x1cc000,0x4000)]
def va2off(va):
    for v,s,o,fs in SEG:
        if v<=va<v+min(s,fs): return o+(va-v)
    return None
def off2va(o):
    for v,s,of,fs in SEG:
        if of<=o<of+fs: return v+(o-of)
    return None
def s16(va):
    o=va2off(va)
    if o is None: return None
    e=data.find(b"\0",o)
    return data[o:e].decode("latin1") if e>=0 else None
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
import bisect
def fstart(va):
    i=bisect.bisect_right(starts,va)-1
    return starts[i] if i>=0 else None
def fend(va):
    i=bisect.bisect_right(starts,va)
    return starts[i] if i<len(starts) else TEXT_VA+TEXT_SIZE
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
def dis(va,endva):
    o=va2off(va)
    return list(md.disasm(data[o:o+(endva-va)], va))
def disann(va,endva):
    out=[]; pages={}
    for ins in dis(va,endva):
        note=""; mn=ins.mnemonic; ops=ins.op_str
        if mn=="adrp":
            m=re.match(r"(x\d+), #(0x[0-9a-f]+)",ops)
            if m: pages[m.group(1)]=int(m.group(2),16)
        else:
            mm=re.match(r"(x\d+), \[(x\d+)(?:, #(0x[0-9a-f]+))?\]",ops)
            if mn=="add":
                m2=re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+)$",ops)
                if m2 and m2.group(2) in pages:
                    pages[m2.group(1)]=pages[m2.group(2)]+int(m2.group(3),16)
                    out.append("%#x: %-8s %-40s -> %#x"%(ins.address,mn,ops,pages[m2.group(1)]))
                    continue
            if mm and mm.group(2) in pages:
                t=pages[mm.group(2)]+(int(mm.group(3),16) if mm.group(3) else 0)
                note=" -> %#x"%t
        out.append("%#x: %-8s %-40s%s"%(ins.address,mn,ops,note))
    return out
def xrefs_add(target):
    res=[]
    o=va2off(TEXT_VA)
    insns=dis(TEXT_VA, TEXT_VA+TEXT_SIZE)
    page={}
    prev=[]
    for ins in insns:
        if ins.mnemonic=="adrp":
            m=re.match(r"(x\d+), #(0x[0-9a-f]+)",ins.op_str)
            if m: page[m.group(1)]=(int(m.group(2),16), ins.address)
        elif ins.mnemonic=="add":
            m=re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+)$",ins.op_str)
            if m and m.group(2) in page and page[m.group(2)][0]+int(m.group(3),16)==target:
                res.append(ins.address)
        elif ins.mnemonic in ("b","bl","b.eq","b.ne") :
            page.pop("x0",None)
    return res
if __name__=="__main__":
    if sys.argv[1]=="str":
        for a in sys.argv[2:]:
            print(hex(int(a,16)), repr(s16(int(a,16))))
    elif sys.argv[1]=="dis":
        va=int(sys.argv[2],16)
        if len(sys.argv)>3 and sys.argv[3]=="func":
            st=fstart(va); en=fend(va); print("; func", hex(st), hex(en), en-st)
            print("\n".join(disann(st,en)))
        else:
            n=int(sys.argv[3]) if len(sys.argv)>3 else 40
            print("\n".join(disann(va,va+4*n)))
    elif sys.argv[1]=="xrefs":
        for a in sys.argv[2:]:
            t=int(a,16); r=xrefs_add(t); print(hex(t), s16(t), [hex(x) for x in r])
