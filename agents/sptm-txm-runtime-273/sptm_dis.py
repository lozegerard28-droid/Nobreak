import struct,sys,bisect,json
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
path='/tmp/work/sptm27/sptm.t8110.release.macho'; d=open(path,'rb').read(); BASE=0xfffffff027004000
nc=struct.unpack_from('<I',d,16)[0]; off=32; sects=[]
for _ in range(nc):
 cmd,sz=struct.unpack_from('<II',d,off)
 if cmd==0x19:
  name=d[off+8:off+24].split(b'\0')[0].decode(); ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
  for __ in range(ns):
   sn=d[so:so+16].split(b'\0')[0].decode(); addr,size=struct.unpack_from('<QQ',d,so+32); fo=struct.unpack_from('<I',d,so+48)[0]
   sects.append((name,sn,addr,size,fo)); so+=80
 off+=sz
starts=json.load(open('/tmp/work/sptm_starts.json')) if False else None
# recompute starts words
text=[s for s in sects if s[0]=='__TEXT_EXEC' and s[1]=='__text'][0]; _,_,tva,tsz,tfo=text
words=struct.unpack('<%dI'%(tsz//4),d[tfo:tfo+tsz//4*4])
starts=[tva+i*4 for i,w in enumerate(words) if w in (0xd503245f,0xd503237f,0xd503233f,0xd50323bf)]
def fo(va):
 for seg,sn,addr,size,foff in sects:
  if addr<=va<addr+size and foff: return foff+(va-addr)
 return None
def cstr(va):
 o=fo(va)
 if o is None: return None
 e=d.find(b'\0',o)
 s=d[o:e]
 try:return s.decode()
 except:return repr(s[:80])
def sx(v,b): return v-(1<<b) if v&(1<<(b-1)) else v
def annot(ins):
    # detect adrp+add manually outside? just branch target already in op_str; add string if target cstring from adrp handled by caller? no
    return ''
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
va=int(sys.argv[1],0); n=int(sys.argv[2]) if len(sys.argv)>2 else 200
j=bisect.bisect_right(starts,va)-1
end=starts[j+1] if j+1<len(starts) else tva+tsz
if va==starts[j]: end_for_print=end
else: end_for_print=va+n*4
raw=d[fo(va):fo(end_for_print)]
print(f'; fn_start={starts[j]:#x} next={end:#x} size={end-starts[j]:#x} dump {va:#x}..{end_for_print:#x}')
# precompute adrp/add string annotations by scanning instruction list
insns=list(md.disasm(raw,va))
ann={}
for i,ins in enumerate(insns):
    w=struct.unpack_from('<I',raw,i*4)[0] if i*4+4<=len(raw) else 0
    # use capstone op_str parse for adrp target
    if ins.mnemonic=='adrp':
        try:
            reg=ins.op_str.split(',')[0].strip(); tgt=int(ins.op_str.split('#')[1].strip(),0)
        except: continue
        for k in range(1,7):
            if i+k>=len(insns): break
            ins2=insns[i+k]
            if ins2.mnemonic=='add' and ins2.op_str.startswith(reg+','):
                try: imm=int(ins2.op_str.split('#')[1].strip(),0)
                except: continue
                s=cstr(tgt+imm)
                if s: ann[i+k]=repr(s[:120])
                break
            if reg in ins2.op_str.split(',')[0]:
                pass
for i,ins in enumerate(insns):
    extra=(' ; '+ann[i]) if i in ann else ''
    print(f'{ins.address:#018x}  {ins.mnemonic:<8s} {ins.op_str}{extra}')
