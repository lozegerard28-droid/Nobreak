#!/usr/bin/env python3
"""Verifications reproductibles xlog3 (statique, libsqlite3 27.3 + images dsc).
Sort les faits verifies sur stdout (redirige vers out/xlog3_check.txt) et echoue si un fait change."""
import sys, os, struct, hashlib
sys.path.insert(0,'agents/ios-sqlite/tools')
from disasm_libsqlite import Image
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA

DYL='/tmp/nb-ios-sqlite/out/libsqlite3.dylib'
EXP_SHA='9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
assert sha(DYL)==EXP_SHA, "sha256 dylib inattendu"
img=Image(DYL)
def ins1(va,n=1):
    md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
    out=[]
    for i in md.disasm(img.read(va,4*n), va):
        out.append((i.address,i.mnemonic,i.op_str))
        if len(out)>=n: break
    return out
def txt(va): return ' ; '.join(f"{a:#x}:{m} {o}" for a,m,o in ins1(va,1))
def rd64(va): return struct.unpack('<Q', img.read(va,8))[0]
print("== 0. dylib", sha(DYL))

# --- 1. xLog / pLogArg / config
print("\n== 1. site xLog et _sqlite3_log")
for va,exp in [(0x19e7ab05c,'ldr x8, [x21, #0x378]'), (0x19e7ab0d8,'ldr x0, [x9, #0x380]'),
               (0x19e7ab0dc,'add x2, sp, #0x28'), (0x19e7ab0e0,'mov x1, x19'), (0x19e7ab0e4,'blraaz x8'),
               (0x19e7ab0bc,'ldrb w8, [sp, #0x25]'), (0x19e7ab0b4,'ldr w8, [sp, #0x1c]')]:
    got=txt(va).split(':',1)[1]
    print(f"  {va:#x}: {got}")
    assert got==exp, (va,got,exp)
assert rd64(0x1edec2378)==0 and rd64(0x1edec2380)==0, "xLog/pLogArg non nuls dans le fichier"
print("  xLog=0x1edec2378 pLogArg=0x1edec2380 (0 dans le fichier)")
print("  StrAccum: zText=[sp+0x10]=sp+0x28, mxAlloc=[sp+0x18]=0x1400 (5120 o) ;",
      txt(0x19e7ab07c), "|", txt(0x19e7ab084), "|", txt(0x19e7ab088))

# --- 2. OP_Halt: P1 brut -> p->rc et LogAbort(p, p1, ...)
print("\n== 2. OP_Halt (VdbeExec) : P1 brut 32 bits")
for va,exp in [(0x19e7c2200,'ldr x0, [x28, #0x160]'), (0x19e7c2204,'ldr w8, [x22, #4]'),
               (0x19e7c9340,'str w8, [x28, #0x34]'), (0x19e7c9358,'str w8, [x28, #0x34]'),
               (0x19e7c9368,'ldr w8, [x22, #0xc]'), (0x19e7c9798,'ldr w1, [x22, #4]'),
               (0x19e7c97a8,'bl #0x19e846e74')]:
    got=txt(va).split(':',1)[1]
    print(f"  {va:#x}: {got}")
    assert got==exp, (va,got,exp)
# --- 3. sqlite3VdbeLogAbort
print("\n== 3. sqlite3VdbeLogAbort 0x19e846e74")
for va,exp in [(0x19e846e98,'mov x19, x1'), (0x19e846f1c,'adrp x1, #0x19e93c000'),
               (0x19e846f24,'mov x0, x19'), (0x19e846f28,'bl #0x19e7ab014')]:
    got=txt(va).split(':',1)[1]
    print(f"  {va:#x}: {got}")
    assert got==exp, (va,got,exp)
print("  format:", img.strings.get('statement aborts at %d: %s; [%s%s]'))

# --- 4. gadget x0 + slot
print("\n== 4. gadget 0x19e913078")
for va,exp in [(0x19e913094,'ldp x8, x0, [x0, #0x18]'), (0x19e9130a0,'paciza x16'),
               (0x19e9130a4,'mov x7, x16'), (0x19e9130a8,'add x1, sp, #8'), (0x19e9130ac,'blraaz x8'),
               (0x19e913088,'stp x1, x7, [sp, #8]'), (0x19e91308c,'add x8, x0, #0x28'), (0x19e913090,'str x8, [sp, #0x18]')]:
    got=txt(va).split(':',1)[1]
    print(f"  {va:#x}: {got}")
    assert got==exp, (va,got,exp)
w=rd64(0x1e4154af8)
assert w==0x802000001e913078, hex(w)
print(f"  slot 0x1e4154af8 = {w:#x} -> S(0x19e913078) auth=1 key=IA div=0")

# --- 5. table aSyscall (__AUTH.__data 0x1ef3aaa80)
print("\n== 5. aSyscall (slots signes __AUTH.__data)")
AS={0x1ef3aaaa8:'open',0x1ef3aaac0:'close',0x1ef3aaad8:'access',0x1ef3aaaf0:'getcwd',0x1ef3aab08:'stat',
    0x1ef3aab20:'fstat',0x1ef3aab38:'ftruncate',0x1ef3aab50:'fcntl',0x1ef3aab68:'read',0x1ef3aab80:'pread',
    0x1ef3aabb0:'write',0x1ef3aabc8:'pwrite',0x1ef3aabf8:'fchmod',0x1ef3aac28:'unlink',0x1ef3aac40:'?c40',
    0x1ef3aac58:'mkdir',0x1ef3aac70:'rmdir',0x1ef3aac88:'fchown',0x1ef3aaca0:'?ca0',0x1ef3aacb8:'mmap',
    0x1ef3aacd0:'munmap',0x1ef3aad00:'?d00',0x1ef3aad18:'?d18',0x1ef3aad30:'?d30'}
for va,nm in AS.items():
    w=rd64(va); auth=(w>>63)&1; key=(w>>49)&3; div=(w>>48)&1; dv=(w>>32)&0xffff; tgt=0x180000000+(w&0xffffffff)
    assert auth==1 and key==0 and div==0 and dv==0, (hex(va),hex(w))
    print(f"  {va:#x} {nm:8s} -> {tgt:#x}")
# wrappers
print("  wrappers:")
for va,exp in [(0x19e833368,'mov x3, x2'),(0x19e833390,'b #0x1a00d1370'),
               (0x19e833394,'mov x4, x3'),(0x19e8333c4,'b #0x1a00d9440'),
               (0x19e833338,'str x2, [sp]'),(0x19e83333c,'bl #0x1a00d04f0'),
               (0x19e833364,'b #0x1a00cf260')]:
    got=txt(va).split(':',1)[1]
    print(f"    {va:#x}: {got}")
    assert got==exp, (va,got,exp)
assert txt(0x19e8332fc).split(':',1)[1]=='adrp x8, #0x1edec5000'
print("    open wrapper hooks globals: 0x1edec5b08")  # ldr [x8,#0xb10] / [x9,#0xb08]
print("      ", txt(0x19e8332fc), "|", txt(0x19e833300), "|", txt(0x19e833308), "|", txt(0x19e83330c))

# --- 6. sites d'appel des slots write/pwrite/read/pread (adrp 0x1ef3aa000 + ldr immediat)
print("\n== 6. sites d'appel aSyscall write/pwrite/read/pread")
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.skipdata=True
rows=list(md.disasm(img.data[img.text_off:img.text_off+img.text_size], img.text_va))
want={0xbb0:'write',0xbc8:'pwrite',0xb68:'read',0xb80:'pread'}
sites={}
for k,i in enumerate(rows):
    if i.mnemonic=='ldr':
        if ',' not in i.op_str: continue
        dreg,mem=i.op_str.split(',',1)
        if not dreg.strip().startswith('x'): continue
        dreg=dreg.strip()
        if '#' not in mem: continue
        try: off=int(mem.split('#')[1].split(']')[0],0)
        except Exception: continue
        if off in want:
            # check adrp of base within previous 4 insns to 0x1ef3aa000
            base=mem.strip('[] ').split(',')[0].strip()
            ok=False
            for q in range(max(0,k-4),k):
                if rows[q].mnemonic=='adrp' and rows[q].op_str.startswith(base+',') and '0x1ef3aa000' in rows[q].op_str: ok=True
            if ok:
                sites.setdefault(want[off],[]).append(i.address)
for nm in ['write','pwrite','read','pread']:
    lst=sites.get(nm,[])
    print(f"  {nm}: {len(lst)} sites:", ' '.join(f"{a:#x}" for a in lst))
assert len(sites['write'])==2 and len(sites['pwrite'])>=3 and len(sites['read'])==2 and len(sites['pread'])==4
# 4e site pwrite (base x22 chargee plus tot) : verification directe
assert txt(0x19e7a9f3c).split(':',1)[1]=='ldr x8, [x22, #0xbc8]'
print("  pwrite 4e site (base x22) : 0x19e7a9f3c -> ldr x8, [x22, #0xbc8]")

# --- 7. _storePointerAt (Foundation)
FP='/tmp/xlog3/dsc/Foundation'
if os.path.exists(FP):
    fimg=Image(FP)
    got=list(fimg.dis_stream(0x180ae4748,0x180ae4750))
    print("\n== 7. Foundation _storePointerAt 0x180ae4748:", ' ; '.join(f"{a:#x}:{m} {o}" for a,m,o in got))
    assert got[0][1]=='str' and got[0][2]=='x2, [x0, x1, lsl #3]' and got[1][1]=='ret'
else:
    print("\n== 7. Foundation absent (/tmp/xlog3/dsc) - lancer scripts/fetch_imgs.sh")

# --- 8. tables VFS inscriptibles (__DATA_DIRTY 0x1edec1b28..)
print("\n== 8. tables VFS en __DATA_DIRTY (exemple 0x1edec1be8..0x1edec1c60)")
for va in [0x1edec1be8,0x1edec1bf0,0x1edec1bf8,0x1edec1c00,0x1edec1c28,0x1edec1c30,0x1edec1c38,0x1edec1c40,0x1edec1c50,0x1edec1c58,0x1edec1c60]:
    w=rd64(va); auth=(w>>63)&1; key=(w>>49)&3; dv=(w>>32)&0xffff
    print(f"  {va:#x}: word={w:#x} auth={auth} key={key} div={dv:#x} -> {0x180000000+(w&0xffffffff):#x}")
    assert auth==1 and key==0 and dv==0
print("\nOK: toutes les assertions passent")
