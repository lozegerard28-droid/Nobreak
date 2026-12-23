import sys,re,pickle,bisect,time,struct
sys.path.insert(0,'/tmp/sptm-deep')
from kern import Kernel
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM
path=sys.argv[1]; out=sys.argv[2]
t0=time.time()
k=Kernel(path)
e=k.entry('com.apple.kernel')
funcs=sorted(e.funcs)
def func_of(va):
    i=bisect.bisect_right(funcs,va)-1
    return funcs[i] if i>=0 else None
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
bl={}; adrpadd={}; adr={}
for s in e.sects:
    if s['name'] not in ('__text','__bootcode','__hib_text'): continue
    raw=k.data[s['offset']:s['offset']+s['size']]
    regs={}
    for ins in md.disasm(raw, s['addr']):
        m=ins.mnemonic; op=ins.op_str
        if m=='adrp':
            mm=re.match(r'(x\d+), #(0x[0-9a-f]+)', op)
            if mm: regs[mm.group(1)]=int(mm.group(2),16)
        elif m=='adr':
            mm=re.match(r'(x\d+), #(0x[0-9a-f]+)', op)
            if mm:
                a=int(mm.group(2),16); adr.setdefault(a,[]).append((ins.address,func_of(ins.address)))
        elif m in ('add','ldr','ldrb','ldrh','ldrsw','ldur','str','stp','ldp'):
            parts=[p.strip() for p in op.split(',')]
            if m=='add' and len(parts)==3 and parts[0]==parts[1] and parts[0] in regs and parts[2].startswith('#'):
                try: imm=int(parts[2][1:],0)
                except: continue
                a=regs[parts[0]]+imm; adrpadd.setdefault(a,[]).append((ins.address,func_of(ins.address)))
                regs[parts[0]]=a
            elif m in ('ldr','ldrb','ldrh','ldrsw') and len(parts)>=2 and '[' in parts[1]:
                mm=re.match(r'\[(x\d+)(?:, #(0x[0-9a-f]+))?\]', parts[1])
                if mm and mm.group(1) in regs and mm.group(2) and (mm.group(1)!='sp'):
                    a=regs[mm.group(1)]+int(mm.group(2),16); adrpadd.setdefault(a,[]).append((ins.address,func_of(ins.address)))
            elif m in ('stp','ldp') and len(parts)==4 and parts[2].startswith('[') is False:
                pass
        elif m in ('bl','b') and op.startswith('#'):
            try: t=int(op[1:],16)
            except: continue
            if m=='bl': bl.setdefault(t,[]).append((ins.address,func_of(ins.address)))
        elif m in ('ret','retab'):
            regs.clear()
pickle.dump({'funcs':funcs,'bl':bl,'adrpadd':adrpadd,'adr':adr}, open(out,'wb'))
print('done in %.1fs funcs=%d bl_targets=%d adrpadd=%d adr=%d' % (time.time()-t0,len(funcs),len(bl),len(adrpadd),len(adr)))
