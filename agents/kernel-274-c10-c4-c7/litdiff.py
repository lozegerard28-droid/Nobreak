import re
def constb(p,s):
    d=open(p,'rb').read(); return d[0x63c0:0x63c0+s]
a=constb("/tmp/sandbox274/sandbox_273.macho",0x1f5989)
b=constb("/tmp/sandbox274/sandbox_274.macho",0x1f7999)
def runs(x,minlen=6):
    out=[]
    for m in re.finditer(rb"[\x20-\x7e]{%d,}"%minlen,x):
        out.append((m.start(),m.group()))
    return out
ra,rb=runs(a),runs(b)
print("runs273",len(ra),"runs274",len(rb))
newb=[(o,s) for o,s in rb if s not in a]
gonea=[(o,s) for o,s in ra if s not in b]
print("truly new in 274 (run not substring of 273):",len(newb))
for o,s in newb: print(f" NEW274 @{o:#x} {s!r}")
print("truly gone from 273:",len(gonea))
for o,s in gonea: print(f" GONE273 @{o:#x} {s!r}")
