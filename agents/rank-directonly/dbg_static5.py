import struct
from capstone import *
data=open('/tmp/nb-ios-sqlite/out/libsqlite3.dylib','rb').read()
text_va=0x19e790998; text_off=0x998; text_sz=0x1a0010
base=0x19e790000
W=list(struct.unpack_from(f"<{text_sz//4}I", data, text_off))
def callers(tgt):
    res=[]
    for i,w in enumerate(W):
        if (w & 0xFC000000)==0x94000000:
            imm=w & 0x3ffffff
            if imm & (1<<25): imm-=(1<<26)
            if text_va+4*i+imm*4==tgt: res.append(text_va+4*i)
    return res
def prev_pro(va):
    i=(va-text_va)//4
    if i<0 or i>=len(W): return None
    for j in range(i, max(0,i-2048), -1):
        if W[j] in (0xD503237F, 0xD503233F): return text_va+4*j
    return None
def next_fn(a):
    i=(a-text_va)//4
    for j in range(i+1, len(W)):
        if W[j] in (0xD503237F, 0xD503233F): return text_va+4*j
    return text_va+text_sz
print("callers of fts5CursorFirstSorted(0x19e8f095c):", [hex(c) for c in callers(0x19e8f095c)])
xf = callers(0x19e8f095c)
for c in xf:
    fs=prev_pro(c); fe=next_fn(fs)
    print(f"caller {c:#x} in func {fs:#x}..{fe:#x} (size {fe-fs:#x})")
print("callers of f1 0x19e8e4840:", [hex(c) for c in callers(0x19e8e4840)])
print("callers of parse-rank fn 0x19e8e366c:", [hex(c) for c in callers(0x19e8e366c)])
# strings in xfilter function
def cstr(va):
    o=va-base
    if o<0 or o>=len(data): return None
    e=data.find(b'\0', o)
    if e<0 or e-o>160: return None
    try: s=data[o:e].decode()
    except: return None
    return s if len(s)>=3 and all(32<=ord(c)<127 for c in s) else None
def dump_strs(sv, ev):
    regs={}; out=[]
    for a in range(sv, ev, 4):
        i=(a-text_va)//4
        if i<0 or i>=len(W): break
        w=W[i]
        if (w & 0x9F000000)==0x90000000:
            immlo=(w>>29)&3; immhi=(w>>5)&0x7ffff; imm=(immhi<<2)|immlo
            if imm & (1<<20): imm-=(1<<21)
            regs[w&31]=((a & ~0xfff)+(imm<<12), a)
        elif (w & 0x7F800000)==0x11000000:
            rn=(w>>5)&31; imm12=(w>>10)&0xfff; sh=(w>>22)&1
            if sh: imm12<<=12
            if rn in regs and a-regs[rn][1]<=16:
                s=cstr(regs[rn][0]+imm12)
                if s: out.append((a,s))
    return out
for c in xf:
    fs=prev_pro(c); fe=next_fn(fs)
    ss=dump_strs(fs, fe)
    print(f"strings in caller func {fs:#x}:")
    for a,s in ss[:30]: print("  ", hex(a), repr(s))
    # BL targets from that function
    bls=[]
    for a in range(fs, fe, 4):
        i=(a-text_va)//4; w=W[i]
        if (w & 0xFC000000)==0x94000000:
            imm=w & 0x3ffffff
            if imm & (1<<25): imm-=(1<<26)
            bls.append((a, a+imm*4))
    print("BL targets:", [(hex(a),hex(t)) for a,t in bls])
