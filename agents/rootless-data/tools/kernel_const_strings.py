import re, sys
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
def va2off(v):
    for (g,sn,a,sz,o) in sbx:
        if a<=v<a+sz: return o+(v-a)
    return None
a=int(sys.argv[1],16); b=int(sys.argv[2],16)
o=va2off(a); blob=data[o:o+(b-a)]
for m in re.finditer(rb"[ -~]{3,}", blob):
    print("%#x  %s"%(a+m.start(), m.group().decode()))
