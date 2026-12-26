#!/usr/bin/env python3
"""fsroot2 — faits statiques 27.3 pour la capacité « root fichier » (2 arguments).

À lancer avec le venv qui a capstone + lief :
    /tmp/nb-ios-venv/bin/python scripts/static_fsroot2.py > out/static_fsroot2.txt

Source : /tmp/nb-ios-sqlite/out/libsqlite3.dylib (iOS 27.3 24C69, sha256 9e269802…,
base image 0x19e790000). Réutilise le chargeur Mach-O de agents/jop-step2/scripts/lib.py.
Aucun test iPhone, aucune émulation : lecture seule du binaire.
"""
import os
import struct
import sys
sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "jop-step2", "scripts"))
from lib import Image  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

img = Image()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def cstr(va, n=64):
    b = img.read(va, n)
    return b.split(b"\0")[0].decode("latin1") if b else None


def dec_signed(w):
    if w == 0:
        return None
    if (w >> 63) & 1:
        return 0x180000000 + (w & 0xffffffff)
    if (w >> 62) == 0:
        return 0x180000000 + (w & 0xffffffff)
    return None


def dis(va, n):
    for ins in md.disasm(img.read(va, n), va):
        print(f"  {ins.address:#x}  {ins.mnemonic:8} {ins.op_str}")


def sec_asyscall():
    print("=" * 78)
    print("1) Table aSyscall de libsqlite3 27.3 (base 0x1ef3aaaa0, pas 0x18, "
          "29 entrées comme l'amalgame 3.54.0)")
    print("   [name_ptr (non signé)] [pCurrent (signé auth=1, clé IA, div=0)] "
          "[pDefault (0 dans le fichier)]")
    va = 0x1ef3aaaa0
    for i in range(40):
        w0, w1, w2 = struct.unpack("<QQQ", img.read(va + 0x18 * i, 24))
        if w0 == 0 and w1 == 0 and w2 == 0:
            break
        name = cstr(dec_signed(w0)) if dec_signed(w0) else f"raw{w0:#x}"
        tgt = dec_signed(w1)
        kind = "NULL"
        if tgt:
            if tgt < 0x19e790000 or tgt >= 0x19e9309a8:
                kind = "libsystem/cache"
            else:
                kind = "libsqlite3"
        print(f"  i={i:2d} slot={va + 0x18*i + 8:#x} name={name!r:16} "
              f"pCurrent={('%#x' % tgt) if tgt else 'NULL':12} ({kind}) word={w1:#018x}")
    print("  pread64 / pwrite64 / fallocate / mremap / ioctl : pCurrent = 0 (inutilisés)")
    print("  -> pas de rename, link, symlink, chown, utimes, setxattr dans la table (29 entrées).")


def sec_wrappers():
    print("=" * 78)
    print("2) Enveloppes embarquées dans libsqlite3 (cibles potentielles de F)")
    print("-- open 0x19e8332ec : branche normale = open(path=x0, flags=w1, mode=x2) via stub")
    print("   0x1a00d04f0 ; la branche trace (si [0x1edec5b08]|[0x1edec5b10] != 0) n'est pas")
    print("   prise par défaut (flags sqlite3_os_trace à 0). x2 = mode (unitairement utilisé")
    print("   seulement si flags & O_CREAT). Retour w0 = fd.")
    dis(0x19e8332ec, 0x5c)
    print("-- write 0x19e833368 : conserve (x0, x1, x2) et branche sur le stub 0x1a00d1370")
    dis(0x19e833368, 0x30)
    print("-- pwrite 0x19e833394 : conserve (x0, x1, x2, x3) -> stub 0x1a00d9440")
    dis(0x19e833394, 0x34)
    print("-- robust_open 0x19e8334c0(path=x0, flags=w1, mode=w2, w3, w4) : choisit")
    print("   mode 0644 si w2==0, appelle aSyscall.open (x0, x1, x2) au site 0x19e833588")
    print("   (ou en trace), boucle sur EINTR, renvoie le fd dans w0.")
    dis(0x19e8334c0, 0x80)
    print("-- openDirectory 0x19e7a8370 : aSyscall[17], signé copiable (slot 0x1ef3aac40,")
    print("   mot 0x802000001e7a8370). 2 arguements : (const char *chemin = x0, int *pFd = x1).")
    print("   Copie le chemin (%s), retire les '/' finaux, robust_open(x0, 0, 0, 0, 0) =")
    print("   O_RDONLY (flags 0 en dur), puis `str w8,[x19]` = ÉCRIT LE FD (w0 de")
    print("   robust_open) À L'ADRESSE [x1] CHOISIE. Si fd < 0 : message sqlite3_log")
    print("   (donc un appel xLog/gadget imbriqué) puis retourne un pointeur non nul.")
    dis(0x19e7a8374, 0xd0)
    print("   ... épilogue après 0x19e7a849c : retourne w0=0 si fd>=0, sinon x0=pointeur.")
    print("-- close 0x19e83334c : w0=fd(x0) -> stub 0x1a00cf260 (ou trace). w1 = résidu.")
    print("-- getpagesize 0x19e8333c8 : `mov w0,#0x1d ; bl 0x1a00de030` (non étudié).")


def sec_mutex():
    print("=" * 78)
    print("3) Méthodes mutex par défaut (sqlite3GlobalConfig.mutex, 0x1edec2240..0x1edec22a0)")
    print("   Recopiées par sqlite3MutexInit inliné dans sqlite3_initialize (0x19e79184c..0x19e7919xx) :")
    print("   - config.mutex : xMutexInit 0x2260, xMutexEnd 0x2268, xMutexAlloc 0x2270,")
    print("     xMutexFree 0x2278, xMutexEnter 0x2280, xMutexTry 0x2288, xMutexLeave 0x2290,")
    print("     Held/Notheld 0x2298/0x22a0 = 0 (offset = 0x1edec21ec + 0x74..0xb4).")
    print("   - si bCoreMutex ([0x1edec21ec]) != 0 (défaut) : pthreadMutex* :")
    print("       xMutexInit 0x19e831a60, xMutexEnd 0x19e831a68, xMutexAlloc 0x19e831a70,")
    print("       xMutexFree 0x19e831bb4, xMutexEnter 0x19e831d64, xMutexTry 0x19e831e08,")
    print("       xMutexLeave 0x19e831e44 (paciza calculés à l'init ; table non en données).")
    print("   - sinon (bCoreMutex == 0) : noopMutex* 0x19e832040/48/50/58/5c/60/68.")
    print("   pthreadMutexEnter 0x19e831d64 : ldr w8,[x0] ; cmn w8,#-1 ; ... ldr x0,[x0,#8] ;")
    print("     ldr w8,[x0,#8] ; cmp #1 ; (bl 0x1a00f85f0 ou bl 0x1a00d0770) ; puis b 0x1a00f85e0")
    print("     (w1=0) ou b 0x1a00dcb20 (w1=0x10000) : queue d'appel vers le stub pthread_mutex_lock.")
    print("     -> x1..x7 au retour = résidus internes de libsystem_pthread (non contrôlés).")
    dis(0x19e831d64, 0xa0)
    print("   pthreadMutexTry 0x19e831e08 : renvoie 0/5 (csel) ; pthreadMutexLeave 0x19e831e44 :")
    print("     ldr x0,[x0,#8] ; ... queue d'appel vers stub de unlock.")
    dis(0x19e831e44, 0x1c)
    print("   unixBigLock [0x1edec5af8] : posé dans sqlite3_os_init (0x19e80b4d8 :")
    print("     x0 = bCoreMutex ? xMutexAlloc(0xb = STATIC_VFS1) : 0 ; str x0,[x21,#0xaf8]).")
    print("     -> non nul (pthreadMutexAlloc renvoie un mutex statique) dans BackupAgent2.")
    dis(0x19e80b4bc, 0x28)
    print("   Conséquence : dans unixClose T1 (0x19e7eb618), le site 0x19e7eb6f0 est précédé de")
    print("     ldr x0,[unixBigLock] ; ldr x8,[0x1edec2280] ; blraaz x8  (0x19e7eb680) :")
    print("     x2..x7 au moment de F = résidus du retour de pthread_mutex_lock inside")
    print("     pthreadMutexEnter. Non contrôlés, non connus statiquement.")


def sec_T():
    print("=" * 78)
    print("4) Les 5 T (appel F(arg0=[A0+0x68], arg1=[A0+0x58]) via le slot aSyscall.munmap")
    print("   échangé 0x1ef3aacd0) : ce qui reste dans x2..x7 au site du blraaz x8")
    ts = [
        ("T1 unixClose", 0x19e7eb618, 0x19e7eb6f0, "0x1edec2280 (xMutexEnter) puis 0x19e833050 si +0x10!=0",
         "x2 = résidu de pthread_mutex_lock (pthreadMutexEnter 0x19e831d64) si unixBigLock != 0 ; sinon zMsg"),
        ("T2", 0x19e7f28b0, 0x19e7f29c4, "bl 0x19e832edc ; bl 0x19e834038 ; mutex ; bl 0x19e833050(A0)",
         "x2 = résidu du retour de 0x19e833050 (routine complexe, non modélisée)"),
        ("T3", 0x19e838d18, 0x19e838eac, "bl 0x19e839574(A0,0) ; mutex ; bl 0x19e833050(A0)",
         "x2 = résidu du retour de 0x19e833050"),
        ("T4", 0x19e839e80, 0x19e839fb8, "aucun appel si [A0+0x1c]=0, [A0+0x28]=0, [A0+0xa0]=0",
         "x2 = x2 d'entrée = zMsg (aucune instruction n'écrit x2 sur ce chemin)"),
        ("T5", 0x19e83a8f8, 0x19e83a994, "aucun appel si [A0+0x1c]=0, [A0+0xa0]=0",
         "x2 = x2 d'entrée = zMsg (aucune instruction n'écrit x2 sur ce chemin)"),
    ]
    for name, t, site, pre, res in ts:
        print(f"-- {name} {t:#x} site {site:#x}")
        print(f"   avant F : {pre}")
        print(f"   x2 au blraaz : {res}")
    print("-- Champs de A0 pour T4 (0x19e839e80), chemin propre :")
    print("   +0x1c (octet)=0 (saute 0x19e839eb8..0x19e839eec), +0x28=0 (saute le bloc 0x19e839ef4..),")
    print("   +0xa0=0 (saute le bloc) ; +0x68=arg0 (≠0) ; +0x58=arg1 ; après F :")
    print("   +0x18=0xffffffff (tbnz w0,#31 -> saute close(fd) à 0x19e839fd4) ; +0x30=0 (saute")
    print("   le bloc 0x19e83a050..) ; puis T zéroise A0..A0+0xc0 (6 stp q0) et retourne w0=0.")
    dis(0x19e839e80, 0x140)
    print("-- Champs de A0 pour T5 (0x19e83a8f8), chemin propre : +0x1c=0, +0xa0=0, +0x68=arg0,")
    print("   +0x58=arg1, +0x18=0xffffffff, +0x30=0 ; zéroise A0..A0+0xc0 ; retourne w0=0.")
    dis(0x19e83a8f8, 0x140)
    print("-- Les 5 T sont des pointeurs signés copiables (auth=1, clé IA, div=0) :")
    for nm, t in [("T1", 0x19e7eb618), ("T4", 0x19e839e80), ("T5", 0x19e83a8f8)]:
        print(f"   {nm} {t:#x} : mots signés trouvés à " + ", ".join(
            hex(va) for va in [0x1e4153eb0, 0x1e4153f48, 0x1e4154020]))


def sec_log():
    print("=" * 78)
    print("5) État des registres à l'appel xLog = gadget 0x19e913078 (site 0x19e7ab0e4)")
    print("   _sqlite3_log 0x19e7ab014 (renderLogMsg inliné) :")
    print("   - x0 = [0x1edec2380] (pLogArg), x1 = x19 = iErrCode (rc), x2 = sp+0x28 = zMsg.")
    print("   - zMsg : tampon pile de 0x1400 o (SQLITE_MAX_LOG_MESSAGE = 5120), rempli par")
    print("     sqlite3VXPrintf (bl 0x19e8079d0), terminé NUL (0x19e7ab0b0).")
    print("   - message de sqlite3VdbeLogAbort : \"statement aborts at %d: %s; [%s%s]\"")
    print("     (pc, p->zErrMsg, préfixe trigger, zSql) ; 5120 o max.")
    print("   - x3..x6 = résidus laissés par bl 0x19e8079d0 (non contrôlés).")
    dis(0x19e7ab0cc, 0x28)
    print("   gadget 0x19e913078 (signé, copiable, slot 0x1e4154af8, mot 0x802000001e913078) :")
    print("   - reçoit (x0=pLogArg=T, x1=rc, x2=zMsg, x7=résidu) ;")
    print("   - stp x1,x7,[sp,#8] ; ldp x8,x0,[x0,#0x18] (x8=fn=[T+0x18], x0=arg=[T+0x20]) ;")
    print("   - mov x7, paciza(0x19e9135e8) ; add x1,sp,#8 ; blraaz x8.")
    print("   => fn(x0=arg 64 bits choisi, x1=&frame_gadget, x2=zMsg, x3..x6=résidus, x7=paciza).")
    dis(0x19e913078, 0x40)
    print("   => avec fn = T4 ou T5 : F(x0=[A0+0x68], x1=[A0+0x58], x2=zMsg, ...).")
    print("      zMsg = pointeur PILE (~0x16f..., plusieurs milliards) -> n énorme pour write/read.")


def sec_fd():
    print("=" * 78)
    print("6) Fds et écriture : rappel des mesures labo (agents/rootfilewrite) et bornes")
    print("   Trace labo (plain_base.fs.log) : source fd=3, sortie fd=5, journal fd=6, dossier fd=7")
    print("   (l'outil de test garde fd=4). Dans BackupAgent2 : 0,1,2 + XPC/libxpc + éventuels")
    print("   fichiers MobileBackup ; ouvertures SQLite (source, sortie, journal, temp) avant notre SQL.")
    print("   -> le fd rendu par open() n'est pas déterminable statiquement (plage ~5..15).")
    print("   - open(path, flags) : wrapper 0x19e8332ec ; mode = x2 (résidu). w0=fd perdu par T.")
    print("   - openDirectory(path, pFd) : écrit le fd (O_RDONLY) à [pFd] -> seul moyen de")
    print("     capturer un fd dans une case mémoire choisie (mais lecture seule).")
    print("   - write(fd, buf, n) : n = x2 = zMsg (adresse pile) ; sémantique Darwin non vérifiable ici.")


if __name__ == "__main__":
    sec_asyscall()
    sec_wrappers()
    sec_mutex()
    sec_T()
    sec_log()
    sec_fd()
