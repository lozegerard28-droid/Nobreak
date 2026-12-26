#!/usr/bin/env python3
"""Version corrigee : suit adrp+add pour former l'adresse du global, liste les globaux
inscriptibles de libsqlite3 27.3 qui sont *appeles* (ldr xN,[global] ; ... blraaz xN) avec
le contexte des ~10 insns avant l'appel."""
import sys, re
sys.path.insert(0,'agents/ios-sqlite/tools')
from disasm_libsqlite import Image
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA
img=Image('/tmp/nb-ios-sqlite/out/libsqlite3.dylib')
WR=[('__AUTH',0x1ef3aaa80,0x878),('__DATA',0x1eba97e00,0x190),('__DATA',0x1eba980d8,0x2700),('__DATA_DIRTY',0x1edec1b00,0x3f50),('__DATA_DIRTY',0x1edec5a50,0x308)]
def wrname(va):
    for nm,b,sz in WR:
        if b<=va<b+sz: return nm
    return None
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
rows=list(md.disasm(img.data[img.text_off:img.text_off+img.text_size], img.text_va))
R={}  # reg -> ('pg',base) or ('addr',va)
loads=[]
for k,i in enumerate(rows):
    m=i.mnemonic; o=i.op_str
    if m=='adrp':
        p=o.split(','); 
        if len(p)==2:
            try: R[p[0].strip()]=('pg',int(p[1].strip().lstrip('#'),16))
            except Exception: pass
        continue
    if m=='add' and ',' in o:
        p=[x.strip() for x in o.split(',')]
        if len(p)==3 and p[2].startswith('#'):
            try: imm=int(p[2][1:],0)
            except Exception: imm=None
            if imm is not None and p[0]==p[1] and isinstance(R.get(p[0]),tuple) and R[p[0]][0]=='pg':
                R[p[0]]=('addr',R[p[0]][1]+imm)
                continue
            if imm is not None and isinstance(R.get(p[1]),tuple) and R[p[1]][0]=='pg':
                R[p[0]]=('addr',R[p[1]][1]+imm)
                continue
            if imm is not None and isinstance(R.get(p[1]),tuple) and R[p[1]][0]=='addr':
                R[p[0]]=('addr',R[p[1]][1]+imm); continue
        if p[0] in R: R[p[0]]=None
        continue
    if m in ('ldr','ldrb','ldrh','ldrsw','str','strb','strh','stur','sturb','sturh','ldur','ldurb','ldurh') and '[' in o:
        p=[x.strip() for x in o.split(',',1)]
        if len(p)!=2: continue
        mem=p[1]; mb=mem.strip('[] ').split(',')[0].strip()
        mo=re.search(r'#(-?0x[0-9a-f]+|-?\d+)',mem); off=int(mo.group(1),0) if mo else 0
        base=R.get(mb)
        va=None
        if isinstance(base,tuple) and base[0]=='pg': va=base[1]+off
        elif isinstance(base,tuple) and base[0]=='addr': va=base[1]+off
        if va and wrname(va) and m.startswith('ldr') and p[0].startswith('x'):
            # look ahead for call through that reg
            reg=p[0]
            call=None
            for q in range(k+1,min(k+16,len(rows))):
                q1=rows[q]
                if q1.mnemonic in ('blraaz','blraa','braaz','braa') and q1.op_str.split(',')[0].strip()==reg:
                    call=q; break
                if q1.mnemonic in ('bl','ret','retab'): break
                if q1.mnemonic=='ldr' and q1.op_str.strip()==f"{reg}, [sp": break
            ctx=' ; '.join(f"{rows[x].address:#x}:{rows[x].mnemonic} {rows[x].op_str}" for x in range(max(0,k-10),min(len(rows),k+4)))
            loads.append((va,i.address,ctx,call))
        continue
    # other writes to regs: clear addr tag if dest is reg
    if m.startswith(('mov','ldp','ldp','ldr','movz','movk')) and o:
        d=o.split(',')[0].strip()
        if d in R and m not in ('cmp','tst'): R[d]=None
out={}
for va,site,ctx,call in loads:
    out.setdefault(va,[]).append((site,ctx,call))
f=open('agents/xlog3/out/slot_calls2.txt','w')
tot=0
for va in sorted(out):
    items=out[va]; calls=[it for it in items if it[2] is not None]
    if not calls: continue
    tot+=len(calls)
    f.write(f"\n===== VA={va:#x} ({wrname(va)}) loads={len(items)} appels={len(calls)}\n")
    for (site,ctx,call) in calls[:12]:
        q=rows[call]
        f.write(f"  CALL@{q.address:#x} {q.mnemonic} {q.op_str}  (load@{site:#x})\n      {ctx}\n")
f.close()
print("appels:",tot,"globaux:",sum(1 for va in out if any(it[2] for it in out[va])))
