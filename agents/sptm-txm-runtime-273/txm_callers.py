import struct,bisect
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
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
starts=[]
for seg,sn,addr,size,fo in sects:
 if 'TEXT' in seg and sn in ('__text','__bootcode'):
  code=d[fo:fo+size]; words=struct.unpack('<%dI'%(len(code)//4),code[:len(code)//4*4])
  starts += [addr+i*4 for i,w in enumerate(words) if w in (0xd503245f,0xd503237f,0xd503233f,0xd50323bf)]
starts=sorted(set(starts))
def fn(va):
 j=bisect.bisect_right(starts,va)-1; return starts[j], (starts[j+1]-starts[j] if j+1<len(starts) else None)
def sx(v,b):return v-(1<<b) if v&(1<<(b-1)) else v
targets={0xfffffff017033a6c:'devmode_decide',0xfffffff01703a88c:'qa_getter',0xfffffff017068fcc:'setup_node1',0xfffffff01706f9f0:'setup_node2',0xfffffff017035ca0:'log',0xfffffff017039990:'panic_assert',0xfffffff0170416b0:'check_fn'}
for seg,sn,addr,size,fo in sects:
 if seg!='__TEXT_EXEC' or sn!='__text':continue
 code=d[fo:fo+size]; words=struct.unpack('<%dI'%(len(code)//4),code[:len(code)//4*4])
 for i,w in enumerate(words):
  if w>>26 not in (0x25,0x05):continue
  imm=w&0x03ffffff; imm=sx(imm,26); tgt=addr+i*4+imm*4
  if tgt in targets:
   f,sz=fn(addr+i*4); print(targets[tgt],'caller site',hex(addr+i*4),'fn',hex(f),'size',sz)
# scan adrp+add/ldr/str for globals of interest
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
text=[s for s in sects if s[0]=='__TEXT_EXEC' and s[1]=='__text'][0]; _,_,tva,tsz,tfo=text
insns=list(md.disasm(d[tfo:tfo+tsz],tva))
# map adrp reg page for next 12 insns simplistic by register name
watch={0xfffffff017088db0:'devmode_globals',0xfffffff017088db3:'qa_bool',0xfffffff017088db4:'usercfg_byte?',0xfffffff017088db5:'devmode_bool',0xfffffff017088dbc:'xart_word',0xfffffff017020390:'policy_global',0xfffffff017020692:'policy+0x302?',0xfffffff01702039a:'policy+0xa mode',0xfffffff017020395:'policy+5 pcc'}
print('\nwatch addr refs (adrp+add exact or adrp then ldr/str imm):')
for i,ins in enumerate(insns):
 if ins.mnemonic!='adrp':continue
 try:
  reg=ins.op_str.split(',')[0].strip(); page=int(ins.op_str.split('#')[1].strip(),0)
 except:continue
 for k in range(1,13):
  if i+k>=len(insns):break
  ins2=insns[i+k]
  # stop if reg overwritten by non-add/ldr/str? crude: only inspect first uses
  txt=ins2.op_str
  poss=[]
  if ins2.mnemonic=='add' and txt.startswith(reg+','):
   try:poss.append(page+int(txt.split('#')[1].strip().split(',')[0],0))
   except:pass
  if ins2.mnemonic in ('ldrb','strb','ldr','str','ldrh','strh') and reg in txt:
   # immediate after #? capstone format [x19, #3]
   import re
   m=re.search(r'#(-?0x[0-9a-f]+|-?\d+)',txt)
   if m:poss.append(page+int(m.group(1),0))
  for va in poss:
   if va in watch:
    f,sz=fn(ins2.address); print(watch[va],hex(va),'site',hex(ins2.address),ins2.mnemonic,ins2.op_str,'fn',hex(f),'size',sz)
