#!/usr/bin/env python3
"""Heuristic classification of pointer-looking 8-byte slots in the data sections."""
import struct, json
from collections import Counter
data=open("/tmp/nb-ios-sqlite/out/libsqlite3.dylib","rb").read()
SECS=[("__DATA.__data",0x1c8000,0x190,0x1eba97e00),
      ("__DATA_DIRTY.__data",0x1cc000,0x3f50,0x1edec1b00),
      ("__AUTH.__data",0x1c4000,0x878,0x1ef3aaa80),
      ("__DATA_CONST.__const",0x1bc000,0x1e70,0x1e0d43ae0),
      ("__AUTH_CONST.__const",0x1c0000,0x1230,0x1e41539d8)]
TEXT=(0x19e790998,0x19e790998+0x1a0010)
DSC_LO=0x19e790000; DSC_HI=0x2f407c000+0x9000
def dsc_name(t):
    if TEXT[0]<=t<TEXT[1]: return "text"
    if 0x19e9309b0<=t<0x19e9309b0+0x876c: return "const"
    if 0x19e93911c<=t<0x19e93911c+0xcf72: return "cstring"
    if 0x19e94608e<=t<0x19e94608e+0x835: return "oslog"
    if 0x1e0d43ae0<=t<0x1e0d45950: return "DATA_CONST"
    if 0x1e41539d8<=t<0x1e4154c08: return "AUTH_CONST"
    if 0x1ef3aaa80<=t<0x1ef3ab2f8: return "AUTH"
    if 0x1eba97e00<=t<0x1eba97f90: return "DATA"
    if 0x1eba980d8<=t<0x1eba9a7e8: return "DATA.bss"
    if 0x1edec1b00<=t<0x1edec5a50: return "DATA_DIRTY"
    if 0x1edec5a50<=t<0x1edec5d58: return "DATA_DIRTY.bss"
    return "other:%#x"%t
rows=[]
for name,off,size,va in SECS:
    blob=data[off:off+size]
    for i in range(0,len(blob)-7,8):
        q=struct.unpack_from("<Q",blob,i)[0]
        if q==0: continue
        slot=va+i
        auth=(q>>63)&1; bind=(q>>62)&1; nxt=(q>>51)&0x7ff
        kind=None; tgt=None
        if bind:
            if auth:
                key=(q>>49)&3; div=(q>>32)&0xffff; ordn=q&0xffffffff
                kind="bind-auth"; tgt=("ord",ordn)
            else:
                ordn=q&0xffffff; add=(q>>24)&0xff
                kind="bind"; tgt=("ord",ordn)
        elif auth:
            key=(q>>49)&3; ad=(q>>48)&1; div=(q>>32)&0xffff; t=q&0xffffffff
            # dsc offset encoded: target = 0x180000000 + t (mod 2^32)
            tt=0x180000000+t
            kind="auth"; tgt=tt
        else:
            # plain rebase: low 36 bits, bits 36..50 should be 0
            if ((q>>36)&0x7fff)==0 and (q&0xFFFFFFFFF)!=0:
                tt=0x180000000+(q&0xFFFFFFFFF)
                if DSC_LO<=tt<DSC_HI:
                    kind="rebase"; tgt=tt
        if kind: rows.append((slot,name,kind,tgt,q))
print("classified slots:",len(rows), Counter((r[1],r[2]) for r in rows))
with open("/tmp/dsc-target/slots.tsv","w") as fh:
    for slot,name,kind,tgt,q in rows:
        if kind in ("auth","rebase") and isinstance(tgt,int):
            fh.write("%#x\t%s\t%s\t%#x\t%s\n"%(slot,name,kind,tgt,dsc_name(tgt)))
        else:
            fh.write("%#x\t%s\t%s\t%s\t\n"%(slot,name,kind,tgt))
# print rebase (data pointers) and binds per section
for sec in ("__DATA_DIRTY.__data","__DATA.__data","__AUTH.__data","__DATA_CONST.__const","__AUTH_CONST.__const"):
    print("\n==",sec)
    for slot,name,kind,tgt,q in rows:
        if name!=sec: continue
        if kind=="rebase":
            print("  %#x rebase -> %#x (%s)"%(slot,tgt,dsc_name(tgt)))
        elif kind=="bind":
            print("  %#x bind ord=%s add=%#x"%(slot,tgt[1],(q>>24)&0xff))
        elif kind=="bind-auth":
            print("  %#x bind-auth key=%d div=%#x ord=%s"%(slot,(q>>49)&3,(q>>32)&0xffff,tgt[1]))
