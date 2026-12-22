#!/usr/bin/env python3
"""Diff fonction par fonction de deux Mach-O (meme ordre de fonctions)."""
import struct, sys, hashlib, difflib
from capstone import *

P27='/tmp/mb/27.3-24C69/24C69__iPhone14,2/System/Library/PrivateFrameworks/MobileBackup.framework/backupd'
P31='/tmp/mb/27.3.1-24C101/24C101__iPhone14,2/System/Library/PrivateFrameworks/MobileBackup.framework/backupd'

def sections(path):
    d=open(path,'rb').read()
    magic,cputype,cpusub,filetype,ncmds,sizeofcmds,flags,res=struct.unpack_from('<IiiIIIII',d,0)
    off=32; out={}; starts=None
    for _ in range(ncmds):
        cmd,cmdsize=struct.unpack_from('<II',d,off)
        if cmd==0x19:
            name=d[off+8:off+24].rstrip(b'\0').decode()
            vmaddr,vmsize,fileoff,filesize=struct.unpack_from('<QQQQ',d,off+24)
            out[name]=(vmaddr,vmsize,fileoff,filesize)
        elif cmd==0x26:
            dataoff,datasize=struct.unpack_from('<II',d,off+8)
            blob=d[dataoff:dataoff+datasize]; i=0; addr=0; starts=[]
            while i<len(blob):
                v=0; sh=0
                while True:
                    b=blob[i]; i+=1; v|=(b&0x7f)<<sh
                    if not (b&0x80): break
                    sh+=7
                if v==0: break
                addr+=v; starts.append(0x100000000+addr)
        off+=cmdsize
    return d,out,starts

md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True; md.skipdata=True

def norm(code, base):
    toks=[]
    for ins in md.disasm(code, base):
        if ins.id==0:
            toks.append('BYTE'); continue
        parts=[ins.mnemonic]
        for op in ins.operands:
            if op.type==CS_OP_REG:
                parts.append('r'+str(op.reg))
            elif op.type==CS_OP_IMM:
                if ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL):
                    parts.append('T'+str(op.imm-base))
                else:
                    parts.append('#'+str(op.imm))
            elif op.type==CS_OP_MEM:
                parts.append('M[%s+%s]'%(op.mem.base,op.mem.disp))
            else:
                parts.append('?')
        toks.append(' '.join(parts))
    return toks

def funcs(path):
    d,segs,starts=sections(path)
    vma,vmsz,foff,fsz=segs['__TEXT']
    fns=[]
    for i,s in enumerate(starts):
        e=starts[i+1] if i+1<len(starts) else vma+vmsz
        code=d[foff+(s-vma):foff+(e-vma)]
        toks=norm(code, s)
        h=hashlib.sha1('\n'.join(toks).encode()).hexdigest()[:10]
        fns.append((s,e-s,h,len(toks)))
    return fns

A=funcs(P27); B=funcs(P31)
print('27.3:',len(A),'27.3.1:',len(B))
sm=difflib.SequenceMatcher(None,[x[1] for x in A],[x[1] for x in B],autojunk=False)
ops=sm.get_opcodes()
print('blocs:',{t:sum(1 for o in ops if o[0]==t) for t in ('equal','replace','delete','insert')})
changed=[]
for tag,i1,i2,j1,j2 in ops:
    if tag=='equal':
        for i,j in zip(range(i1,i2),range(j1,j2)):
            if A[i][2]!=B[j][2]:
                changed.append(('same-size',A[i],B[j]))
    elif tag in ('replace','delete','insert'):
        print('==',tag,'A[%d:%d] B[%d:%d]'%(i1,i2,j1,j2))
        for i in range(i1,i2):
            print('   A %#x size=%d ins=%d hash=%s'%(A[i][0],A[i][1],A[i][3],A[i][2]))
        for j in range(j1,j2):
            print('   B %#x size=%d ins=%d hash=%s'%(B[j][0],B[j][1],B[j][3],B[j][2]))
print('== same-size content changes:',len(changed))
for tag,a,b in changed:
    print('   A %#x size=%d ins=%d -> B %#x size=%d ins=%d'%(a[0],a[1],a[3],b[0],b[1],b[3]))
