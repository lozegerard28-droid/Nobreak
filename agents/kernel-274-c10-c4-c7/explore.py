import struct
def get(path, off, size):
    d=open(path,'rb').read(); return d[off:off+size]
# 27.3 const fileoff 0x63c0 size 0x1f5989 addr 0xfffffff0079567e0 ; segment __TEXT addr 0xfffffff007954420
# mapping VA->file: file = va - segaddr + segfileoff(0x4000)
def va_to_off(va, segaddr, segfileoff): return va-segaddr+segfileoff
for label,path,segaddr in [("273","/tmp/sandbox274/sandbox_273.macho",0xfffffff007954420),("274","/tmp/sandbox274/sandbox_274.macho",0xfffffff00796bd60)]:
    d=open(path,'rb').read()
    const_off=0x63c0 if label=="273" else 0x63c0
    b=d[const_off:const_off+0x2000]
    print("==",label)
    for i in range(0,0x400,8):
        v,=struct.unpack_from("<Q",b,i)
        print(f"+{i:#06x} {v:#018x}  low34={v&0x3ffffffff:#x} hi={v>>34:#x}")
    print()
