import struct,sys
def sections(path):
    d=open(path,'rb').read()
    magic,cputype,cpusub,filetype,ncmds,sizeofcmds,flags,res=struct.unpack_from("<IIIIIIII",d,0)
    print(path, "size",len(d),"ncmds",ncmds)
    off=32
    for i in range(ncmds):
        cmd,cmdsize=struct.unpack_from("<II",d,off)
        if cmd==0x19: # LC_SEGMENT_64
            name=d[off+8:off+24].split(b'\0')[0].decode()
            vmaddr,vmsize,fileoff,filesize,maxprot,initprot,nsects,sflags=struct.unpack_from("<QQQQIIII",d,off+24)
            print(f" SEG {name} vmaddr={vmaddr:#x} vmsize={vmsize:#x} fileoff={fileoff:#x} filesize={filesize:#x} nsects={nsects}")
            soff=off+72
            for j in range(nsects):
                sname=d[soff:soff+16].split(b'\0')[0].decode()
                segname=d[soff+16:soff+32].split(b'\0')[0].decode()
                addr,size,foff,align,reloff,nreloc=struct.unpack_from("<QQIIII",d,soff+32)
                print(f"   SEC {segname}.{sname} addr={addr:#x} size={size:#x} fileoff={foff:#x}")
                soff+=80
        off+=cmdsize
for p in sys.argv[1:]: sections(p); print()
