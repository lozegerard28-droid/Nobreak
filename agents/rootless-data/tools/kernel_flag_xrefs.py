import struct, sys
sys.path.insert(0, "agents/kernel-274-diff")
import parse_fileset as pf
BIN="../lab/13pro/27.3-24C69/kernelcache.bin"
data=open(BIN,"rb").read()
top=pf.parse_macho(data,0)
ent={n:(va,fo) for n,va,fo in top["entries"]}
def getsecs(entry):
    va,fo=ent[entry]; info=pf.parse_macho(data,fo); out=[]
    for s in info["segs"]:
        for (sn,a,sz,off) in s["sects"]:
            if sz: out.append((s["name"],sn,a,sz,off))
    return out
sbx=getsecs("com.apple.security.sandbox")
for target,name in [(0xfffffff009ff8954,"check_class_ent"),(0xfffffff009ff89f0,"ent_lookup"),(0xfffffff009ff82c8,"xattr_check"),(0xfffffff009ff8374,"fn_8374"),(0xfffffff009ff94a8,"fn_94a8"),(0xfffffff009ff9108,"convert_dv_path"),(0xfffffff009ff8f80,"fn_8f80")]:
    pat=struct.pack("<Q",target)
    hits=[]
    for (g,sn,a,sz,o) in sbx:
        blob=data[o:o+sz]; i=0
        while True:
            j=blob.find(pat,i)
            if j<0: break
            hits.append((g,sn,a+j)); i=j+1
    print(name,hex(target),"data refs:",[("%s.%s %#x"%h) for h in hits][:10])
# context of 0x80000008 constants in text
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM
text=[s for s in sbx if s[1]=="__text"][0]
_,_,TVA,TSZ,TOFF=text
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
ins=list(md.disasm(data[TOFF:TOFF+TSZ], TVA))
for i,x in enumerate(ins):
    if x.mnemonic=="movk" and "#0x8000, lsl #16" in x.op_str:
        # look back up to 3 for mov wN,#8/0x8000 ...
        ctx=[ins[j].mnemonic+" "+ins[j].op_str for j in range(max(0,i-3),min(len(ins),i+4))]
        if any("mov" in c and (", #8" in c or "#0x80000000" in c or "#0x8000" in c) for c in ctx):
            print("%#x"%x.address, " | ".join(ctx))
