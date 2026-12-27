import struct,bisect,json
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
path='/tmp/work/sptm27/txm.iphoneos.release.macho'; d=open(path,'rb').read()
nc=struct.unpack_from('<I',d,16)[0]; off=32; sects=[]
for _ in range(nc):
 cmd,sz=struct.unpack_from('<II',d,off)
 if cmd==0x19:
  name=d[off+8:off+24].split(b'\0')[0].decode(); ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
  for __ in range(ns):
   sn=d[so:so+16].split(b'\0')[0].decode(); addr,size=struct.unpack_from('<QQ',d,so+32); fo=struct.unpack_from('<I',d,so+48)[0]
   sects.append(dict(seg=name,sn=sn,addr=addr,size=size,fo=fo)); so+=80
 off+=sz
def fo(va):
 for s in sects:
  if s['addr']<=va<s['addr']+s['size'] and s['fo']: return s['fo']+(va-s['addr'])
 return None
def cstr_at_fo(o):
 e=d.find(b'\0',o); return d[o:e].decode('utf-8','replace')
def va_str(va):
 o=fo(va); return cstr_at_fo(o) if o is not None else None
# target strings (file offsets from strings command are file offsets)
targets={}
for foff in [0xd00,0x1005,0x103f,0x106b,0x109c,0x10cd,0x1108,0x113f,0x1172,0x22f7,0x2313,0x2352,0x2397,0x23c5,0x5894]:
 s=cstr_at_fo(foff)
 # map file offset to VA via section containing fo
 va=None
 for sec in sects:
  if sec['fo']<=foff<sec['fo']+sec['size']: va=sec['addr']+(foff-sec['fo'])
 targets[va]=s
print('targets:')
for va,s in targets.items(): print(hex(va),repr(s))
# function starts in executable sections
starts=[]
execsecs=[s for s in sects if 'TEXT' in s['seg'] and s['sn'] in ('__text','__bootcode')]
for sec in execsecs:
 code=d[sec['fo']:sec['fo']+sec['size']]; words=struct.unpack('<%dI'%(len(code)//4),code[:len(code)//4*4])
 for i,w in enumerate(words):
  if w in (0xd503245f,0xd503237f,0xd503233f,0xd50323bf): starts.append(sec['addr']+i*4)
starts=sorted(set(starts)); print('starts',len(starts))
def sx(v,b): return v-(1<<b) if v&(1<<(b-1)) else v
def adrp_t(pc,w):
 imm=(((w>>5)&0x7ffff)<<2)|((w>>29)&3); return (pc&~0xfff)+(sx(imm,21)<<12)
hits=[]
for sec in execsecs:
 code=d[sec['fo']:sec['fo']+sec['size']]; n=len(code)//4; words=struct.unpack('<%dI'%n,code[:n*4])
 for i,w in enumerate(words):
  pc=sec['addr']+i*4
  cand=[]
  if (w&0x9f000000)==0x90000000:
   rn=w&31; page=adrp_t(pc,w)
   for k in range(1,10):
    if i+k>=n: break
    w2=words[i+k]
    if (w2&0xff800000)==0x91000000 and ((w2>>5)&31)==rn:
     imm=(w2>>10)&0xfff; sh=(w2>>22)&1; cand.append((page+(imm<<(12*sh)),pc+k*4,'adrp+add'))
    if (w2&0x1f)==rn and (w2>>24) in (0x11,0xaa,0x8b,0x6b,0xea,0xaa): pass
  if (w&0x9f000000)==0x10000000:
   imm=(((w>>5)&0x7ffff)<<2)|((w>>29)&3); cand.append((pc+sx(imm,21),pc,'adr'))
  if (w&0xff000000)==0x58000000:
   imm=sx((w>>5)&0x7ffff,19)<<2; cand.append((pc+imm,pc,'ldr-lit'))
  for va,site,kind in cand:
   if va in targets: hits.append((va,site,sec['seg']+'.'+sec['sn'],kind))
print('\nhits:')
for va,site,sec,kind in hits:
 j=bisect.bisect_right(starts,site)-1; fn=starts[j] if j>=0 else None; nxt=starts[j+1] if j+1<len(starts) else None
 print(f"{targets[va]!r} @{site:#x} {kind} {sec} fn={fn:#x} size={(nxt-fn) if nxt else '?'}")
# pointer hits in data sections (raw VA and chained low)
print('\nptr hits:')
for sec in sects:
 if not sec['fo'] or sec['size']<8: continue
 blob=d[sec['fo']:sec['fo']+sec['size']]
 for i in range(0,len(blob)-7,8):
  v=struct.unpack_from('<Q',blob,i)[0]
  for va,s in targets.items():
   if v==va or (v&0x3ffffffff)==(va-0xfffffff017000000):
    print(sec['seg']+'.'+sec['sn'],hex(sec['addr']+i),'raw',hex(v),repr(s))
json.dump({'starts':starts,'hits':hits},open('/tmp/work/txm_scan.json','w'),default=lambda x:x)
