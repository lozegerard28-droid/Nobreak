import struct, lief
from capstone import *
DYLIB='/tmp/nb-ios-sqlite/out/libsqlite3.dylib'
class Img:
    def __init__(self, path=DYLIB):
        self.path=path
        self.data=open(path,'rb').read()
        import hashlib; self.sha=hashlib.sha256(self.data).hexdigest()
        self.m=lief.MachO.parse(path).at(0)
        self.segs=[(s.virtual_address, s.virtual_address+s.virtual_size, s.file_offset, s.file_size, s.name) for s in self.m.segments]
        self.syms=sorted([(s.value,s.name) for s in self.m.symbols if s.value])
        self.md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); self.md.detail=False
    def off(self,va):
        for v0,v1,fo,fs,n in self.segs:
            if v0<=va<v1: return fo+(va-v0)
        return None
    def u32(self,va):
        o=self.off(va); return struct.unpack_from('<I',self.data,o)[0]
    def u64(self,va):
        o=self.off(va); return struct.unpack_from('<Q',self.data,o)[0]
    def cstr(self,va,n=200):
        o=self.off(va); e=self.data.index(b'\0',o); return self.data[o:e][:n].decode('latin1')
    def sym_at(self,a):
        r=None
        for v,nm in self.syms:
            if v<=a: r=(v,nm)
            else: break
        return (r[1]+'+%d'%(a-r[0])) if r else '?'
    def dis(self,va,n=60,stop_at_ret=True):
        o=self.off(va); out=[]
        for i in self.md.disasm(self.data[o:o+n*4], va):
            out.append((i.address,i.mnemonic,i.op_str))
            if stop_at_ret and i.mnemonic in ('ret','retab'): break
        return out
    def dec_signed(self,va):
        w=self.u64(va); a=w>>63; key=(w>>49)&3; div=(w>>32)&0xffff; t=w&0xffffffff
        if a and t: return ('S(0x%x)'%(0x180000000+t), key, div)
        return (hex(w), None, None)
