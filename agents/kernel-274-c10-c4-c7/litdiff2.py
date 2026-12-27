import re
def constb(p,s):
    d=open(p,'rb').read(); return d[0x63c0:0x63c0+s]
a=constb("/tmp/sandbox274/sandbox_273.macho",0x1f5989)
b=constb("/tmp/sandbox274/sandbox_274.macho",0x1f7999)
def runs(x,minlen=8):
    return [(m.start(),m.group()) for m in re.finditer(rb"[\x20-\x7e]{%d,}"%minlen,x)]
def clean(s):
    # strip leading prefix byte if plausible (0x40-0x5f and rest lowercase start)
    if len(s)>4 and 0x40<=s[0]<=0x7a:
        return s[1:]
    return s
def interesting(s):
    return bool(re.fullmatch(rb"[A-Za-z0-9_.\-/]+",s)) and (b'.' in s or b'/' in s or b'-' in s)
for label,X,Y in [("NEW274",b,a),("GONE273",a,b)]:
    print("==",label)
    seen=set()
    for o,s in runs(X):
        c=clean(s)
        if c in seen: continue
        seen.add(c)
        if not interesting(c): continue
        if c not in Y and s not in Y:
            print(f" @{o:#x} run={s!r} clean={c!r}")
