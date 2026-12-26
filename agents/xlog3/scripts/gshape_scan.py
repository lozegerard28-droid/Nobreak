#!/usr/bin/env python3
"""Scan 'forme G' : pour chaque cible signee portable H(x0=A0 fait 64 bits, x1=A1 = u32 choisi
zro-extendu, x2=A2 = &zMsg sur la pile), classer ce que H fait de A1 (entier, drapeaux, taille)
et de A2 (pointeur vers la chaine du message) et de A0.
Sortie TSV : T owner symbol | kind | site | target | args | note
kinds:
  CALL_A2  : un appel recoit A2 (ou une valeur derivee) comme argument (pointeur)
  CALL_A1  : un appel recoit A1 comme valeur 32 bits (w1/w..) ou entree
  STORE_A2 : A2 est stocke en memoire ([A0+off] ou autre)
  DEREF_A1 : A1 utilise comme pointeur (inutile en pratique : 32 bits)
  DISPATCH  : appel indirect via un pointeur charge depuis [A0+...]
"""
import sys, os, bisect, glob
sys.path.insert(0,'agents/ios-sqlite/tools')
from disasm_libsqlite import Image
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA

ROOT='.'
TARGETS='agents/universe2/out/unique_targets.tsv'
IMG={}
for f in glob.glob('/tmp/xlog3/dsc/*'):
    IMG[os.path.basename(f)]=f
IMG['libsqlite3.dylib']='/tmp/nb-ios-sqlite/out/libsqlite3.dylib'
cache={}
def get_img(name):
    if name in cache: return cache[name]
    p=IMG.get(name)
    if not p or not os.path.exists(p): cache[name]=None; return None
    try:
        img=Image(p)
    except Exception:
        cache[name]=None; return None
    cache[name]=img
    return img

def tok_str(t):
    if isinstance(t,str): return t
    return t[0]+'('+','.join(str(x) for x in t[1:])+')'

def scan_func(img, va, max_insn=260):
    s=img.func_start(va)
    if s!=va:
        # target may be mid-function? still start at va
        pass
    md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
    data=img.read(va, max_insn*4)
    ev=[]
    R={f'x{i}':('A',i) for i in range(8)}
    # x8..x28 unknown ; sp
    def norm(r): return r.strip()
    def val_of(op):
        # op like 'w1'-> ('W',1); 'x1'->('A',1) ; else register name or imm
        return None
    out=[]
    for ins in md.disasm(data, va):
        m=ins.mnemonic; o=ins.op_str
        a=ins.address
        if m=='ret' or m=='retab':
            out.append((a,m,o,'ret')); break
        if m in ('pacibsp','paciasp','autibsp','autiasp','b','b.eq','b.ne','b.lt','b.gt','b.le','b.ge','b.hi','b.lo','b.hs','b.cs','b.cc','cbz','cbnz','tbz','tbnz'):
            if m=='b':
                out.append((a,m,o,'tail?'))
                break
            continue
        if m in ('mov','movz','movk','movn','orr','and','add','sub','lsl','lsr','asr','uxtw','sxtw','csel','csinc','neg','mvn','adds','subs','cmp','cmn','tst','ccmp','extr','ubfx','sbfx','bfi','bfxil'):
            # crude 2-op tracking
            if ',' in o and m in ('mov','movz','movk','add','sub','orr','and','lsl','lsr','uxtw','sxtw','csel','csinc'):
                parts=[p.strip() for p in o.split(',')]
                dst=parts[0]; src=parts[1] if len(parts)>1 else ''
                if m=='mov' and src in R:
                    R[dst]=R[src]
                    if dst.startswith('w') and isinstance(R[dst],tuple) and R[dst][0]=='A':
                        R[dst]=('W',R[dst][1])
            continue
        if m.startswith('ldr') or m.startswith('ldur'):
            parts=[p.strip() for p in o.split(',',1)]
            if len(parts)<2: continue
            dst=parts[0]; mem=parts[1]
            base=mem.strip('[] ').split(',')[0].strip()
            off=0
            import re
            mo=re.search(r'#(-?0x[0-9a-f]+|-?\d+)',mem)
            if mo:
                try: off=int(mo.group(1),0)
                except Exception: off=0
            if m.endswith('pre') or ']!' in mem or m.endswith('post'): pass
            src=R.get(base,'U')
            w='32' if dst.startswith('w') else '64'
            if isinstance(src,tuple) and src[0]=='A' and src[1]==0:
                R[dst]=('V',0,off,w)
            elif isinstance(src,tuple) and src[0]=='A' and src[1]==1:
                R[dst]=('P1',1,off,w)  # x1 used as pointer
            elif isinstance(src,tuple) and src[0]=='A' and src[1]==2:
                R[dst]=('PA2',2,off,w) # x2 deref
            elif isinstance(src,tuple) and src[0]=='V':
                R[dst]=('V',src[1],(src[2],off),w)
            elif isinstance(src,tuple) and src[0]=='W':
                R[dst]=('V',src[1],off,w) if False else ('V',src[1],('w',off),w) if False else src
            elif src in ('ADDR','G'):
                pass
            else:
                R[dst]='U'
            continue
        if m.startswith('str') or m.startswith('stur') or m.startswith('stp') or m.startswith('st'):
            parts=[p.strip() for p in o.split(',',1)]
            if len(parts)<2: continue
            srcs=parts[0].split(',') if m.startswith('stp') else [parts[0]]
            mem=parts[1]
            base=mem.strip('[] ').split(',')[0].strip()
            b=R.get(base,'U')
            toks=[R.get(s.strip(),'U') for s in srcs]
            if isinstance(b,tuple) and b[0]=='A' and b[1]==0:
                for t in toks:
                    if isinstance(t,tuple) and t[0] in ('A','W') and t[1] in (1,2):
                        out.append((a,m,o,('STORE_TO_A0',tok_str(t))))
            elif isinstance(b,tuple) and b[0]=='A' and b[1] in (1,2):
                out.append((a,m,o,('STORE_TO_A12',tok_str(b),','.join(tok_str(t) for t in toks))))
            continue
        if m in ('bl','blraaz','blraa','braaz','braa','blr','bra','tailb') or m.startswith('bl'):
            if m in ('bl','tailb') :
                tgt=o.strip()
            else:
                tgt='reg:'+o.split(',')[0].strip()
            args=[R.get(f'x{i}','U') for i in range(6)]
            out.append((a,m,o,('CALL',tgt,args)))
            # clobber x0..x18
            for i in range(0,19): R[f'x{i}']='U'
            for i in range(0,19): R[f'w{i}']='U'
            if m in ('tailb',):
                break
            continue
    return out

def classify(events):
    kinds={}
    for (a,m,o,ev) in events:
        if isinstance(ev,tuple) and ev[0]=='CALL':
            tgt,args=ev[1],ev[2]
            usesA2=False; usesA1=False; usesA0=False
            for t in args:
                if isinstance(t,tuple):
                    if t[0]=='A' and t[1]==2 or t[0]=='PA2': usesA2=True
                    if t[0]=='A' and t[1]==1 or t[0]=='W' and t[1]==1 or t[0]=='P1': usesA1=True
                    if t[0]=='A' and t[1]==0 or t[0]=='V' and t[1]==0: usesA0=True
            if usesA2: kinds.setdefault('CALL_A2',[]).append((a,tgt,[tok_str(t) for t in args]))
            if usesA1 and usesA2: kinds.setdefault('CALL_A1A2',[]).append((a,tgt,[tok_str(t) for t in args]))
            elif usesA1: kinds.setdefault('CALL_A1',[]).append((a,tgt,[tok_str(t) for t in args]))
            if tgt.startswith('reg:'):
                kinds.setdefault('CALL_REG',[]).append((a,tgt,[tok_str(t) for t in args]))
        elif isinstance(ev,tuple) and ev[0]=='STORE_TO_A0':
            if ev[1] in ('A(1)','W(1)','A(2)'): kinds.setdefault('STORE_A12',[]).append((a,m,o,ev[1]))
        elif isinstance(ev,tuple) and ev[0]=='STORE_TO_A12':
            kinds.setdefault('DEREF_A12',[]).append((a,m,o,ev[1],ev[2]))
    return kinds

def main():
    rows=[l.rstrip('\n').split('\t') for l in open(TARGETS)][1:]
    out=open('agents/xlog3/out/gshape_hits.tsv','w')
    out.write("T\towner\tsymbol\tkind\tsite\tmnen\top\tdetail\n")
    n=0; missing={}
    for owner,symbol,gap,count in rows:
        img=get_img(owner)
        if img is None:
            missing[owner]=missing.get(owner,0)+1; continue
        va=int(symbol and 0 or 0)
    # need target addresses: unique_targets.tsv has no address! use auth_div0.tsv (slot,lib,section,target,owner,symbol,gap)
    rows=[l.rstrip('\n').split('\t') for l in open('agents/universe2/out/auth_div0.tsv')][1:]
    seen=set()
    for slot,lib,section,target,owner,symbol,gap in rows:
        T=int(target,0); key=(T,owner)
        if key in seen: continue
        seen.add(key)
        img=get_img(owner)
        if img is None:
            missing[owner]=missing.get(owner,0)+1; continue
        n+=1
        ev=scan_func(img,T)
        k=classify(ev)
        for kind,items in k.items():
            for it in items[:6]:
                if kind in ('CALL_A2','CALL_A1A2','CALL_A1','CALL_REG'):
                    a,tgt,args=it
                    out.write(f"{T:#x}\t{owner}\t{symbol}\t{kind}\t{a:#x}\t{''}\t{tgt}\t{' '.join(args)}\n")
                else:
                    out.write(f"{T:#x}\t{owner}\t{symbol}\t{kind}\t{it[0]:#x}\t{it[1]}\t{it[2]}\t{' '.join(str(x) for x in it[3:])}\n")
    out.close()
    print("targets scannes:",n,"owners manquants:",missing)
if __name__=='__main__': main()
