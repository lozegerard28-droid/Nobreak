import sys, struct, bisect
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO
m = MachO(sys.argv[1]); va = int(sys.argv[2], 0)
fs = m.funcs(); i = bisect.bisect_right(fs, va) - 1
start = fs[i]; end = fs[i+1] if i+1 < len(fs) else start + 0x1000
b = m.read_va(start, end - start)
out = []
for j in range(0, len(b)-3, 4):
    w = struct.unpack_from('<I', b, j)[0]; op = w >> 26
    if op in (0b100101, 0b000101):
        imm = w & 0x03FFFFFF
        if imm & 0x02000000: imm -= 0x04000000
        t = (start + j + (imm << 2)) & 0xFFFFFFFFFFFFFFFF
        k = bisect.bisect_right(fs, t) - 1
        out.append((start + j, t, fs[k] if k >= 0 else 0, 'bl' if op == 0b100101 else 'b'))
for a, t, fo, mn in out:
    print("%#x %s %#x (fonction %#x)" % (a, mn, t, fo))
