def const_bytes(path):
    d=open(path,'rb').read()
    return d[0x63c0:0x63c0+0x300000]
a=const_bytes("/tmp/sandbox274/sandbox_273.macho")[:0x1f5989]
b=const_bytes("/tmp/sandbox274/sandbox_274.macho")[:0x1f7999]
print(len(a),len(b),len(b)-len(a))
n=min(len(a),len(b))
first=next(i for i in range(n) if a[i]!=b[i])
print(f"first diff at {first:#x} 273seg_off={first:#x}")
# suffix from end
last_a=len(a)-1; last_b=len(b)-1
while last_a>=0 and a[last_a]==b[last_b]:
    last_a-=1; last_b-=1
print(f"last diff 273 at {last_a:#x}, 274 at {last_b:#x}, common suffix len={len(a)-1-last_a:#x}")
print("273[first-32:first+64]", a[first-32:first+64].hex())
print("274[first-32:first+64]", b[first-32:first+64].hex())
# try resync: search a[first+16:first+64] in b
import re
needle=a[first:first+32]
print("search needle at", b.find(needle, first))
for skip in range(0,0x4000,4):
    idx=b.find(a[first+skip:first+skip+32], first)
    if idx!=-1:
        print(f"273@{first+skip:#x} == 274@{idx:#x} delta271-273={idx-(first+skip):#x}")
        break
