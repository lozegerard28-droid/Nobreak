#!/usr/bin/env python3
"""Verifications xlog3, 2e partie : forme exacte de l'appel xLog, P1, zMsg,
et cibles signees utiles sous la forme G(x0=64 bits choisis, x1=P1, x2=zMsg).

Statique seule (libsqlite3 27.3 + images dsc extraites dans /tmp/xlog3/dsc).
Sort sur stdout (redirige vers out/shape_check.txt) ; echoue si un fait change.
"""
import sys, os, struct, hashlib
sys.path.insert(0, 'agents/ios-sqlite/tools')
from disasm_libsqlite import Image
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

DYL = '/tmp/nb-ios-sqlite/out/libsqlite3.dylib'
EXP_SHA = '9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e'
DSC = '/tmp/xlog3/dsc'
assert hashlib.sha256(open(DYL, 'rb').read()).hexdigest() == EXP_SHA

img = Image(DYL)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.skipdata = True


def ins1(va, n=1):
    out = []
    for i in md.disasm(img.read(va, 4 * n), va):
        out.append((i.address, i.mnemonic, i.op_str))
        if len(out) >= n:
            break
    return out


def txt(va, n=1):
    return ' ; '.join(f"{a:#x}:{m} {o}" for a, m, o in ins1(va, n))


def rd64(va):
    return struct.unpack('<Q', img.read(va, 8))[0]


def cstr(va, maxlen=200):
    o = img.text_off + (va - img.text_va)
    e = img.data.index(b'\0', o)
    return img.data[o:e][:maxlen].decode('latin1')


def check(va, exp):
    got = txt(va).split(':', 1)[1]
    print(f"  {va:#x}: {got}")
    assert got == exp, (hex(va), got, exp)


print("== A. site xLog : 3 registres seulement (x0, x1, x2)")
for va, exp in [
    (0x19e7ab0cc, 'ldr x8, [x21, #0x378]'),
    (0x19e7ab0d0, 'cbz x8, #0x19e7ab0e8'),
    (0x19e7ab0d4, 'adrp x9, #0x1edec2000'),
    (0x19e7ab0d8, 'ldr x0, [x9, #0x380]'),
    (0x19e7ab0dc, 'add x2, sp, #0x28'),
    (0x19e7ab0e0, 'mov x1, x19'),
    (0x19e7ab0e4, 'blraaz x8'),
]:
    check(va, exp)
print("  -> x0 = [0x1edec2380] (pLogArg, inscriptible), x1 = x19 (iErrCode = x0 d'entree),")
print("     x2 = sp+0x28 (tampon StrAccum sur pile, 0x1400 o) ; aucun x3..x7 pose ici (residus).")
check(0x19e7ab044, 'mov x19, x0')
print("  iErrCode conserve 64 bits a l'entree, mais le seul appelant VDBE (LogAbort) charge w1 -> 32 bits zero-etendus.")

print("\n== B. format et contenu de zMsg")
fmt = cstr(0x19e93c172)
print(f"  0x19e93c172 = {fmt!r}")
assert fmt == 'statement aborts at %d: %s; [%s%s]'
print(f"  prefixe trigger (0x19e93c151) = {cstr(0x19e93c151)!r} ; (0x19e93c15b) = {cstr(0x19e93c15b)!r}")
# LogAbort : x1=fmt (0x19e93c172), x0=rc (x19), x2..x5 = pc, zErrMsg, zPrefix, zSql
for va, exp in [
    (0x19e846f1c, 'adrp x1, #0x19e93c000'),
    (0x19e846f20, 'add x1, x1, #0x172'),
    (0x19e846f24, 'mov x0, x19'),
    (0x19e846f28, 'bl #0x19e7ab014'),
]:
    check(va, exp)
# StrAccum init dans _sqlite3_log : zText=sp+0x28, n=0x1400
print("  StrAccum: 0x19e7ab07c/80/84/88 =", txt(0x19e7ab07c), '|', txt(0x19e7ab080), '|', txt(0x19e7ab084), '|', txt(0x19e7ab088))
assert txt(0x19e7ab080).split(':', 1)[1] == 'str x8, [sp, #0x10]'
assert txt(0x19e7ab084).split(':', 1)[1] == 'mov w8, #0x1400'
assert txt(0x19e7ab088).split(':', 1)[1] == 'str w8, [sp, #0x18]'
print("  -> tampon pile de 0x1400 o (5120) ; message = 'statement aborts at <pc>: <zErrMsg>; [<zPrefix><zSql>]'")
print("     pc = (pOp-aOp)/sizeof(Op) ; zSql = p->zSql (texte SQL du VDBE, tronque par le tampon) ;")
print("     zErrMsg = texte de l'erreur (P4.z de OP_Halt via sqlite3VdbeError, vide si P4 non utilise).")
# Op size : pc = (pOp-aOp)>>3 * 0xcccccccccccccccd (inverse de 5) = (pOp-aOp)/40 -> Op = 40 o (0x28)
inv = 0xcccccccccccccccd
assert (5 * inv) & ((1 << 64) - 1) == 1
assert (((0x28 * 5) >> 3) * inv) & ((1 << 64) - 1) == 5
print("  size VdbeOp deduit de LogAbort 0x19e846f00-0x19e846f0c : 40 o (0x28) ; pc = (pOp-aOp)/0x28")

print("\n== C. OP_Halt : P1 brut (32 bits), P2 octet (errorAction)")
for va, exp in [
    (0x19e7c2200, 'ldr x0, [x28, #0x160]'),
    (0x19e7c2204, 'ldr w8, [x22, #4]'),
    (0x19e7c2208, 'cbz x0, #0x19e7c9340'),
    (0x19e7c9340, 'str w8, [x28, #0x34]'),
    (0x19e7c9344, 'ldr w9, [x22, #8]'),
    (0x19e7c9348, 'strb w9, [x28, #0x108]'),
    (0x19e7c9350, 'cbnz w8, #0x19e7c9368'),
    (0x19e7c9798, 'ldr w1, [x22, #4]'),
    (0x19e7c979c, 'mov x0, x28'),
    (0x19e7c97a0, 'mov x2, x22'),
    (0x19e7c97a4, 'mov x3, x23'),
    (0x19e7c97a8, 'bl #0x19e846e74'),
]:
    check(va, exp)
print("  -> P1 (u32 brut, aucun masque) -> p->rc ([Vdbe+0x34]) ; P2 (u8) -> errorAction ([Vdbe+0x108]) ;")
print("     si P1 != 0 : sqlite3VdbeLogAbort(p, P1, pOp, aOp) -> sqlite3_log(P1, fmt, ...) -> x1 = zero_extend32(P1).")
print(f"  iErrCode = P1 : au choix 1..0xffffffff (0 = pas de log).")

print("\n== D. cibles signees portables utiles sous la forme G(x0=chose, x1=P1, x2=zMsg)")
SLOTS = [
    ('Foundation',     '_storePointerAt',          0x180ae4748, 0x1e20af0b0,
     ['str x2, [x0, x1, lsl #3]', 'ret']),
    ('Security',       '_SecRemoteKeyInit',        0x1896c3cc0, 0x1e28a20d8,
     ['str x1, [x0, #0x18]', 'mov w0, #0', 'ret']),
    ('libcorecrypto.dylib', '_ep_session_set_seqnum', 0x1d539ca0c, 0x1ef9eaa10,
     ['str x1, [x0, #0x40]', 'ret']),
]
for lib, sym, va, slot, exp in SLOTS:
    p = os.path.join(DSC, lib)
    assert os.path.exists(p), f"image absente : {p} (lancer scripts/fetch_imgs.sh)"
    im = Image(p)
    got = []
    for i in md.disasm(im.read(va, 4 * 6), va):
        got.append(f"{i.mnemonic} {i.op_str}".strip())
        if i.mnemonic in ('ret', 'retab'):
            break
    print(f"  {lib:22s} {sym:24s} {va:#x} : " + ' ; '.join(got))
    assert got == exp, (sym, got, exp)
    # slot signe : lire le mot dans l'image d'origine (__AUTH_CONST.__const ou __AUTH.__data)
    w = struct.unpack('<Q', im.read(slot, 8))[0]
    auth = (w >> 63) & 1; key = (w >> 49) & 3; div = (w >> 48) & 1; dv = (w >> 32) & 0xffff
    tgt = 0x180000000 + (w & 0xffffffff)
    print(f"      slot {slot:#x} : mot={w:#x} auth={auth} key={key} div={div} div16={dv:#x} -> {tgt:#x}")
    assert auth == 1 and key == 0 and div == 0 and dv == 0 and tgt == va, (hex(slot), hex(w))

print("\n== E. drapeaux et slots globaux (etat dans le fichier)")
for nm, va in [('xLog', 0x1edec2378), ('pLogArg', 0x1edec2380), ('octet 0x1edec23c4 (os_log)', None)]:
    if va:
        print(f"  {nm} ({va:#x}) = {rd64(va):#x}")
        assert rd64(va) == 0
b = img.read(0x1edec23c4, 1)[0]
print(f"  octet 0x1edec23c4 (relais os_log 0x19e8325d0 si bit0) = {b:#x} (0 dans le fichier)")
print("  hooks open/close/write/pwrite (0x1edec5b08..b28) : dans __DATA_DIRTY.__bss (0x1edec5a50..0x1edec5d58)")
print("     -> nuls au chargement (octets du fichier non significatifs) : wrappers aSyscall -> stubs _open/_write/_pwrite")
print("  0x1edec2398 = 0x40000000 (donnee, pas un slot) ; 0x1edec23a0 = callback de test (w0=0x64/0x48 seul, 1 argument)")

print("\n== F. second hook de config : xSqllog (0x1edec2388) + pSqllogArg (0x1edec2390)")
assert rd64(0x1edec2388) == 0 and rd64(0x1edec2390) == 0
print("  0x1edec2388 = 0x0, 0x1edec2390 = 0x0 (slots inscriptibles __DATA_DIRTY, voisins de xLog/pLogArg)")
for va, exp in [
    (0x19e7a69ec, 'adrp x8, #0x1edec2000'),
    (0x19e7a69f0, 'ldr x8, [x8, #0x388]'),
    (0x19e7a69f4, 'cbz x8, #0x19e7a6a00'),
    (0x19e7a69f8, 'ldr w8, [x20, #0x34]'),
    (0x19e7a6a64, 'ldr x1, [x20, #0x140]'),
    (0x19e7a6a7c, 'adrp x8, #0x1edec2000'),
    (0x19e7a6a80, 'add x8, x8, #0x388'),
    (0x19e7a6a84, 'ldp x9, x0, [x8]'),
    (0x19e7a6a88, 'ldr x1, [x20]'),
    (0x19e7a6a8c, 'mov x2, x21'),
    (0x19e7a6a90, 'mov w3, #1'),
    (0x19e7a6a94, 'blraaz x9'),
]:
    check(va, exp)
print("  -> vdbeInvokeSqllog (dans sqlite3VdbeReset) : si xSqllog != 0 ET v->rc == 0 ET v->zSql != 0 ET v->pc >= 0 :")
print("     xSqllog(pSqllogArg = [0x1edec2390] choisi 64 bits, db = v->db, zExpanded = SQL etendu (tas), 1)")
print("     2 autres sites (echec sqlite3_open_v2 0x19e790f04 ; close avec 'unfinalized statement' 0x19e81a3a0) :")
check(0x19e790f04, 'blraaz x8')
check(0x19e81a3a0, 'blraaz x8')

print("\nOK: toutes les assertions passent")
