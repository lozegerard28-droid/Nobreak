import sys
sys.path.insert(0, "agents/kernel-274-diff")
import parse_fileset as pf
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG
BIN="../lab/13pro/27.3-24C69/kernelcache.bin"
data=open(BIN,"rb").read()
top=pf.parse_macho(data,0)
ent={n:(va,fo) for n,va,fo in top["entries"]}
va,fo=ent["com.apple.security.sandbox"]
info=pf.parse_macho(data,fo)
secs=[]
for s in info["segs"]:
    for (sn,a,sz,off) in s["sects"]:
        if sz: secs.append((s["name"],sn,a,sz,off))
def va2off(v):
    for (g,sn,a,sz,o) in secs:
        if a<=v<a+sz: return o+(v-a),g,sn
    return None,None,None
def cstr(v,maxn=120):
    o,g,sn=va2off(v)
    if o is None: return None
    e=data.find(b"\0",o,o+maxn); raw=data[o:e]
    try:
        s=raw.decode("ascii")
        return s if all(32<=ord(c)<127 for c in s) else None
    except: return None
text=[s for s in secs if s[1]=="__text"][0]
_,_,TEXT_VA,TEXT_SZ,TEXT_OFF=text
start=int(sys.argv[1],16); end=int(sys.argv[2],16)
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
o=TEXT_OFF+(start-TEXT_VA); code=data[o:o+(end-start)]
pages={}
for ins in md.disasm(code, start):
    extra=""
    try:
        if ins.mnemonic=="adrp":
            r=ins.reg_name(ins.operands[0].reg); pages[r]=ins.operands[1].imm & 0xffffffffffffffff
        elif ins.mnemonic in ("add","ldr","ldrb","ldrh","ldrsw","str") and len(ins.operands)>=2:
            if ins.operands[-1].type==CS_OP_IMM and ins.operands[1].type==CS_OP_REG:
                base=ins.reg_name(ins.operands[1].reg)
                if base in pages:
                    t=(pages[base]+ins.operands[-1].imm)&0xffffffffffffffff
                    s=cstr(t)
                    if s: extra='  ; "%s"'%s[:70]
    except Exception: pass
    print("%#x: %-8s %s%s"%(ins.address, ins.mnemonic, ins.op_str, extra))
