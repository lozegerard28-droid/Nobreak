#!/usr/bin/env python3
"""Accurate PC-relative reference collector (v3): state[reg]=absolute value."""
import json, bisect, struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA
from capstone.arm64_const import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM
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
REGIONS={"DATA":(0x1eba97e00,0x1eba9a7e8),"DATA_DIRTY":(0x1edec1b00,0x1edec5d58),"AUTH":(0x1ef3aaa80,0x1ef3b32f8),
         "DATA_CONST":(0x1e0d43ae0,0x1e0d45950),"AUTH_CONST":(0x1e41539d8,0x1e41551a0)}
def region(va):
    for n,(a,b) in REGIONS.items():
        if a<=va<b: return n
    return None
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True; md.detail=True
text=data[TEXT_OFF:TEXT_OFF+TEXT_SIZE]
state={}
refs=[]
for idx,ins in enumerate(md.disasm(text,TEXT_VA)):
    mn=ins.mnemonic
    if mn=="data": 
        state.clear(); continue
    try:
        regs_r, regs_w = ins.regs_access()
        ops_list = list(ins.operands)
    except Exception:
        state.clear(); continue
    if mn=="adrp" and len(ops_list)>=2 and ops_list[0].type==ARM64_OP_REG:
        state[ops_list[0].reg]=ops_list[1].imm
        continue
    # compute value for add/sub reg, reg, #imm
    newval=None; dstreg=None
    if mn in ("add","sub") and len(ops_list)==3 and ops_list[0].type==ARM64_OP_REG and ops_list[1].type==ARM64_OP_REG and ops_list[2].type==ARM64_OP_IMM:
        b=ops_list[1].reg
        if b in state:
            newval = state[b] + (ops_list[2].imm if mn=="add" else -ops_list[2].imm)
            dstreg = ops_list[0].reg
            va=newval; r=region(va)
            if r: refs.append((va,r,ins.address,mn,ins.op_str,fstart(ins.address)))
    if mn in ("movn","movz","movk"):
        pass
    for op in ops_list:
        if op.type==ARM64_OP_MEM and op.mem.base in state:
            va=state[op.mem.base]+op.mem.disp
            r=region(va)
            if r: refs.append((va,r,ins.address,mn,ins.op_str,fstart(ins.address)))
    # update state
    if newval is not None:
        state[dstreg]=newval
        for r in regs_w:
            if r!=dstreg: state.pop(r,None)
    else:
        for r in regs_w:
            state.pop(r,None)
from collections import defaultdict, Counter
byaddr=defaultdict(list)
for va,r,iva,mn,ops,f in refs:
    byaddr[va].append((f,iva,mn,ops))
with open("/tmp/dsc-target/refs3.jsonl","w") as fh:
    for va in sorted(byaddr):
        fh.write(json.dumps({"va":va,"region":region(va),"refs":byaddr[va]})+"\n")
print("refs",len(refs),"distinct",len(byaddr),Counter(region(v) for v in byaddr))
