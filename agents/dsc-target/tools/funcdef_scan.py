#!/usr/bin/env python3
"""Dump the builtin FuncDef table of libsqlite3.dylib 27.3 (aBuiltinFunc region, __DATA_DIRTY)
Decodes nArg/funcFlags (4-byte word at +0), xSFunc/xFinalize (auth-signed), zName (cstring)."""
import struct
data=open("/tmp/nb-ios-sqlite/out/libsqlite3.dylib","rb").read()
base=0x1edec1b00; off=0x1cc000
def q(va): return struct.unpack_from("<Q",data,off+va-base)[0]
def s_at(va):
    b=0x19e93911c; o=0x1a911c
    if b<=va<b+0xcf72:
        p=o+va-b; e=data.find(b"\0",p,p+80)
        return data[p:e].decode("latin1")
def dec_rebase(v):
    if v and (v>>63)==0 and ((v>>62)&1)==0 and ((v>>36)&0x7fff)==0: return 0x180000000+(v&0xFFFFFFFFF)
def dec_auth(v):
    if (v>>63)&1 and not ((v>>62)&1): return 0x180000000+(v&0xFFFFFFFF)
start=0x1edec2840
print("entry\tflags_word\tnArg\tfuncFlags\txSFunc\tzName")
for i in range(0,200):
    e=start+i*0x48
    raw=q(e); narg=struct.unpack("<h",struct.pack("<H",raw&0xffff))[0]; flags=(raw>>32)&0xffffffff
    z=dec_rebase(q(e+0x38)); x=dec_auth(q(e+0x18))
    zs=s_at(z) if z else None
    if zs:
        print("%#x\t%#x\t%d\t%#010x\t%s\t%s"%(e,e,narg,flags,hex(x) if x else "-",zs))
