import sys, struct, re, bisect
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO
m = MachO(sys.argv[1]); va = int(sys.argv[2], 0)
n = int(sys.argv[3], 0) if len(sys.argv) > 3 else None
fs = m.funcs(); i = bisect.bisect_right(fs, va) - 1
start = fs[i]; end = (fs[i+1] if i+1 < len(fs) else start+0x400)
if n: start, end = va, va + n
b = m.read_va(start, end - start)
def cstr(a, n=140):
    s = m.read_va(a, n)
    if not s: return None
    z = s.find(b'\0'); t = s[:z if z>=0 else len(s)]
    try: txt = t.decode('ascii')
    except: return None
    if len(txt) >= 4 and sum(32 <= ord(c) < 127 or c in '\t\n' for c in txt) >= len(txt)-1:
        return txt
    return None
seen=set()
for j in range(0, len(b)-3, 4):
    w = struct.unpack_from('<I', b, j)[0]
    if (w & 0x9F000000) == 0x90000000:
        immlo=(w>>29)&3; immhi=(w>>5)&0x7FFFF; imm=((immhi<<2)|immlo)<<12
        if imm & (1<<32): imm -= 1<<33
        page = ((start+j) & ~0xfff) + imm
        for k in range(j, min(j+32, len(b)-3), 4):
            w2 = struct.unpack_from('<I', b, k)[0]
            if (w2 & 0xFFC00000) == 0x91000000:
                imm12=(w2>>10)&0xFFF; sh=(w2>>22)&1
                if sh: imm12 <<= 12
                s = cstr(page+imm12)
                if s and (page+imm12) not in seen:
                    seen.add(page+imm12); print("  %#x: %r" % (page+imm12, s[:130]))
            if (w2 & 0xFFC00000) == 0xF9400000:
                imm12=((w2>>10)&0xFFF)<<3
                s = cstr(page+imm12)
                if s and (page+imm12) not in seen:
                    seen.add(page+imm12); print("  %#x(l): %r" % (page+imm12, s[:130]))
