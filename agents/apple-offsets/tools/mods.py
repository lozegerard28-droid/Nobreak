import struct, sys
sys.path.insert(0,'/tmp/apple-offsets')
from scan import *
CACHE_BASE=0x180000000
def dec(q):
    return dict(auth=(q>>63)&1,bind=(q>>62)&1,next=(q>>51)&0x7ff,key=(q>>49)&3,adiv=(q>>48)&1,div=(q>>32)&0xffff,target=CACHE_BASE+(q&0xffffffff))
def dump_mod(va,name):
    print("==",name,hex(va))
    o=va2off(va)
    raw=data[o:o+0xd0]
    iv=struct.unpack_from("<i",raw,0)[0]
    print(" iVersion",iv)
    names=["xCreate","xConnect","xBestIndex","xDisconnect","xDestroy","xOpen","xClose","xFilter","xNext","xEof","xColumn","xRowid","xUpdate","xBegin","xSync","xCommit","xRollback","xFindFunction","xRename","xSavepoint","xRelease","xRollbackTo","xShadowName","xIntegrity"]
    for i,nm in enumerate(names):
        q=struct.unpack_from("<Q",raw,8+8*i)[0]
        if q==0: 
            print("  +%#04x %-13s NULL"%(8+8*i,nm)); continue
        d=dec(q)
        print("  +%#04x %-13s q=%016x auth=%d bind=%d key=%d div=%#x -> %#x"%(8+8*i,nm,q,d['auth'],d['bind'],d['key'],d['div'],d['target']))
if __name__=="__main__":
    dump_mod(0x1e41548f8,"fts5 (sqlite3_module)")
    dump_mod(0x1e4154b00,"fts5vocab")
    dump_mod(0x1ef3ab0a0,"bytecode")
