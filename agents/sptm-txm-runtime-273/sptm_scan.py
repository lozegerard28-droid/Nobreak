import struct, bisect, json, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
path=sys.argv[1] if len(sys.argv)>1 else '/tmp/work/sptm27/sptm.t8110.release.macho'
d=open(path,'rb').read()
assert struct.unpack_from('<I',d,0)[0]==0xfeedfacf
ncmds=struct.unpack_from('<I',d,16)[0]; off=32; sects=[]
for _ in range(ncmds):
    cmd,sz=struct.unpack_from('<II',d,off)
    if cmd==0x19:
        name=d[off+8:off+24].split(b'\0')[0].decode(); ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
        for __ in range(ns):
            sn=d[so:so+16].split(b'\0')[0].decode(); addr,size=struct.unpack_from('<QQ',d,so+32); fo=struct.unpack_from('<I',d,so+48)[0]
            sects.append((name,sn,addr,size,fo)); so+=80
    off+=sz
text=[s for s in sects if s[0]=='__TEXT_EXEC' and s[1]=='__text'][0]
_,_,tva,tsz,tfo=text
code=d[tfo:tfo+tsz]; words=struct.unpack('<%dI'%(tsz//4),code[:tsz//4*4])
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
starts=[]
for i,w in enumerate(words):
    if w in (0xd503245f,0xd503237f,0xd503233f,0xd50323bf):
        starts.append(tva+i*4)
starts=sorted(set(starts))
print('text',hex(tva),hex(tsz),'starts',len(starts))
# table A/B/C from known file offsets via sections search: descriptors in __DATA_CONST? Use known VA file offsets from prior report by parsing section mapping
def va_to_fo(va):
    for seg,sn,addr,size,fo in sects:
        if addr<=va<addr+size and fo: return fo+(va-addr)
    raise ValueError(hex(va))
def cstr(va):
    fo=va_to_fo(va); e=d.find(b'\0',fo); return d[fo:e].decode('utf-8','replace')
def resolve_chain(v):
    # chained fixups in SPTM tables: low bits offset from image base 0xfffffff027004000 observed; high bits bind etc
    base=0xfffffff027004000
    return base+(v&0x3ffffffff)
# discover descriptor array by known offsets relative to __DATA_CONST section start? Prior: file 0x8de60 VA 0x...27091e60
for tname,tva_tab in [('A',0xfffffff027022260),('B',0xfffffff027022860),('C',0xfffffff027022e60)]:
    print('TABLE',tname,hex(tva_tab))
    fo=va_to_fo(tva_tab)
    for idx in range(64):
        hv=struct.unpack_from('<Q',d,fo+idx*0x18+0)[0]; nv=struct.unpack_from('<Q',d,fo+idx*0x18+16)[0]
        if hv:
            try: nm=cstr(resolve_chain(nv))
            except Exception as e: nm='?'+str(e)
            handler=resolve_chain(hv)
            j=bisect.bisect_right(starts,handler)-1
            nxt=starts[j+1] if j+1<len(starts) else tva+tsz
            print(f"{idx:2d} {nm:48s} handler={handler:#x} size_from_start={nxt-handler:#x} start_match={starts[j]==handler}")
json.dump(starts,open('/tmp/work/sptm_starts.json','w'))
