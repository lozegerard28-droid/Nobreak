import struct,re
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
path='/tmp/work/sptm27/txm.iphoneos.release.macho'; d=open(path,'rb').read()
nc=struct.unpack_from('<I',d,16)[0]; off=32; sects=[]
for _ in range(nc):
 cmd,sz=struct.unpack_from('<II',d,off)
 if cmd==0x19:
  name=d[off+8:off+24].split(b'\0')[0].decode(); ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
  for __ in range(ns):
   sn=d[so:so+16].split(b'\0')[0].decode(); addr,size=struct.unpack_from('<QQ',d,so+32); fo=struct.unpack_from('<I',d,so+48)[0]
   sects.append((name,sn,addr,size,fo)); so+=80
 off+=sz
# function starts across exec sects
starts=[]
for seg,sn,addr,size,fo in sects:
 if 'TEXT' in seg and sn in ('__text','__bootcode'):
  words=struct.unpack('<%dI'%(size//4),d[fo:fo+size//4*4])
  starts += [addr+i*4 for i,w in enumerate(words) if w in (0xd503245f,0xd503237f)]
starts=sorted(set(starts))
import bisect
def fn(va):
 j=bisect.bisect_right(starts,va)-1
 return starts[j] if j>=0 else va
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.detail=True; md.skipdata=True
POL=0xfffffff017020390; DEV=0xfffffff017088db0; DTG=0xfffffff01702d370
interesting={
 POL:{0,1,2,3,4,5,6,7,8,9,10,0x38,0x48,0x4d,0x4e,0x49,0x4a,0x4b,0x50,0x60,0xf8,0x140,0x158,0x160,0x168,0x170,0x178,0x180,0x181,0x184,0x188,0x1b8,0x1c0,0x1f0,0x1f8,0x200,0x208,0x210,0x218,0x220,0x222,0x223,0x224,0x226,0x228,0x2b0,0x2cc,0x2ce,0x2d2,0x2d4,0x2d8,0x2db,0x2e0},
 DEV:set(range(0,0x18)),
 DTG:{0x28,0x30,0x38,0x378-0x370,0x380-0x370,0x388-0x370,0x390-0x370,0x398-0x370},
}
def regname(ins,op):
 if op.type==ARM64_OP_REG: return ins.reg_name(op.reg)
 return None

def mem_base_disp(ins,op):
 if op.type!=ARM64_OP_MEM:return None
 return ins.reg_name(op.mem.base),op.mem.disp
accesses=[]
for seg,sn,tva,tsz,tfo in sects:
 if 'TEXT' not in seg or sn not in ('__text','__bootcode'):continue
 insns=list(md.disasm(d[tfo:tfo+tsz],tva))
 known={}
 for ins in insns:
  try:
   ops=ins.operands
  except Exception:
   continue
  # record mem accesses before dest overwrite
  for op in ops:
   if op.type==ARM64_OP_MEM and op.mem.base!=0:
    rn=ins.reg_name(op.mem.base)
    if rn in known:
     va=known[rn]+op.mem.disp
     for base,offs in interesting.items():
      if base<=va<base+0x400 and (va-base) in {o+ (0 if base!=DTG else 0) for o in offs}:
       # DTG offs above already relative; all bases: exact relative set sufficient but for POL we list many
       accesses.append((va,base,va-base,ins.address,ins.mnemonic,ins.op_str,fn(ins.address)))
  # update known regs crude
  if ins.mnemonic=='adrp' and len(ops)>=2 and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_IMM:
   v=ops[1].imm & ((1<<64)-1)
   if v<0x100000000000: v+=0xfffffff000000000
   known[ins.reg_name(ops[0].reg)]=v
  elif ins.mnemonic=='add' and len(ops)>=3 and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_REG and ops[2].type==ARM64_OP_IMM:
   src=ins.reg_name(ops[1].reg); dst=ins.reg_name(ops[0].reg)
   if src in known: known[dst]=known[src]+ops[2].imm
   elif dst in known: known.pop(dst,None)
  elif ins.mnemonic=='mov' and len(ops)>=2 and ops[0].type==ARM64_OP_REG and ops[1].type==ARM64_OP_REG:
   src=ins.reg_name(ops[1].reg); dst=ins.reg_name(ops[0].reg)
   if src in known: known[dst]=known[src]
   else: known.pop(dst,None)
  elif ins.mnemonic in ('mov','movz','movk','ldr','ldrb','ldrh','ldur','ldurb','ldurh') and len(ops)>=1 and ops[0].type==ARM64_OP_REG:
   known.pop(ins.reg_name(ops[0].reg),None)
  elif ins.mnemonic=='bl':
   for r in [f'x{i}' for i in range(0,18)]+[f'w{i}' for i in range(0,18)]: known.pop(r,None)
  # any other writing first reg heuristic: if mnemonic not in load/store/cmp/branch and first op reg, invalidate unless add/mov handled
  elif ops and ops[0].type==ARM64_OP_REG and ins.mnemonic not in ('cmp','cmn','tst','nop','isb','dsb','dmb','msr','mrs','pacibsp','autibsp','retab','brk'):
   # stores have first op reg but don't write it; str* keep
   if not ins.mnemonic.startswith('str') and not ins.mnemonic.startswith('stur') and not ins.mnemonic.startswith('stp'):
    known.pop(ins.reg_name(ops[0].reg),None)
for va,base,rel,addr,mn,op,f in accesses:
 bname='POL' if base==POL else ('DEV' if base==DEV else 'DTG')
 print(f"{bname}+{rel:#x} va={va:#x} @{addr:#x} fn={f:#x} {mn} {op}")
