import struct,sys,bisect,json
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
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
def fo(va):
 for seg,sn,addr,size,foff in sects:
  if addr<=va<addr+size and foff: return foff+(va-addr)
 return None
def cstr(va):
 o=fo(va)
 if o is None:return None
 e=d.find(b'\0',o); s=d[o:e]
 try:return s.decode()
 except:return repr(s[:100])
# starts
starts=[]
for seg,sn,addr,size,foff in sects:
 if 'TEXT' in seg and sn in ('__text','__bootcode'):
  code=d[foff:foff+size]; words=struct.unpack('<%dI'%(len(code)//4),code[:len(code)//4*4])
  starts += [addr+i*4 for i,w in enumerate(words) if w in (0xd503245f,0xd503237f,0xd503233f,0xd50323bf)]
starts=sorted(set(starts))
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
va=int(sys.argv[1],0); n=int(sys.argv[2]) if len(sys.argv)>2 else None
j=bisect.bisect_right(starts,va)-1
end=starts[j+1] if j+1<len(starts) else va+(n or 200)*4
start=starts[j] if va==starts[j] or n is None else va
if n is not None: end=va+n*4
print(f'; fn_start={starts[j]:#x} next={starts[j+1] if j+1<len(starts) else 0:#x} dump {start:#x}..{end:#x}')
raw=d[fo(start):fo(end)]
insns=list(md.disasm(raw,start))
ann={}
for i,ins in enumerate(insns):
 if ins.mnemonic=='adrp':
  try:
   reg=ins.op_str.split(',')[0].strip(); tgt=int(ins.op_str.split('#')[1].strip(),0)
  except: continue
  for k in range(1,10):
   if i+k>=len(insns):break
   ins2=insns[i+k]
   if ins2.mnemonic=='add' and ins2.op_str.startswith(reg+','):
    try:imm=int(ins2.op_str.split('#')[1].strip(),0)
    except:continue
    s=cstr(tgt+imm)
    if s is not None and len(s)>0:ann[i+k]=repr(s[:140])
    break
for i,ins in enumerate(insns):
 print(f"{ins.address:#018x}  {ins.mnemonic:<8s} {ins.op_str}"+((' ; '+ann[i]) if i in ann else ''))
