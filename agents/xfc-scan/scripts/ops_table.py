#!/usr/bin/env python3
"""Curated classification of the 24 handled ops of unixFileControl (0x19e7f6b4c, iOS 27.3),
cross-checked against the decoded jump table (204 entries)."""
import os, sys, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *

# op: (case_va, name, family, parg, summary, calls)
T = {
 1:   (0x19e7f6edc, "LOCKSTATE",            "vanilla", "sortie int", "*pArg = eFileLock ([pFile+0x1c])", "-"),
 2:   (0x19e7f6be0, "GET_LOCKPROXYFILE",    "vanilla+Apple", "sortie char*", "si pMethods==table 0x1e4153ce0 : 0x19e834db0(pFile) puis *pArg = [pInode+0x18] ou ':auto: (not held)' ; sinon *pArg=0", "0x19e834db0 -> open/pread/pwrite/fcntl/rename (voir 0x19e836148)"),
 3:   (0x19e7f6be0, "SET_LOCKPROXYFILE",    "vanilla+Apple", "entree char*", "compare *pArg a ':auto:' puis a [pInode+0x18] ; si different et eFileLock==0 : queue 0x19e8354d0(pFile, pArg) (copie le nom, statfs)", "0x19e8354d0 -> 0x19e836634, statfs"),
 4:   (0x19e7f6fc0, "LAST_ERRNO",           "vanilla", "sortie int", "*pArg = lastErrno ([pFile+0x20])", "-"),
 5:   (0x19e7f6fd0, "SIZE_HINT",            "vanilla", "entree i64", "*(u64*)pArg -> [pFile+0x90] ; fstat(fd=[+0x18]) puis 0x19e833a00 (seekAndWrite) / 0x19e834538 (mmap) : etend le fichier", "fstat (0x1ef3aab20), 0x19e833a00, 0x19e834538"),
 6:   (0x19e7f6e78, "CHUNK_SIZE",           "vanilla", "entree int", "[pFile+0x48] = *(u32*)pArg", "-"),
 10:  (0x19e7f6f48, "PERSIST_WAL",          "vanilla", "entree/sortie int", "lit/ecrit le bit 2 de [pFile+0x1e] via *pArg (negatif = lecture)", "-"),
 12:  (0x19e7f6f68, "VFSNAME",              "vanilla", "sortie char*", "*pArg = sqlite3_mprintf(\"%s\", pVfs->zName) ; pVfs=[pFile+8], zName=[pVfs+0x18]", "sqlite3_mprintf (0x19e7d4d58)"),
 13:  (0x19e7f7080, "POWERSAFE_OVERWRITE",  "vanilla", "entree/sortie int", "lit/ecrit le bit 4 de [pFile+0x1e] via *pArg", "-"),
 16:  (0x19e7f7038, "TEMPFILENAME",         "vanilla", "sortie char*", "alloue pVfs->mxPathname octets ; 0x19e8343f0 : snprintf \"%s/etilqs_%llx%c\" (sqlite3_temp_directory) ; *pArg = tampon", "sqlite3_initialize, 0x19e807130, 0x19e8343f0, arc4random_buf"),
 18:  (0x19e7f6d84, "MMAP_SIZE",           "vanilla", "entree/sortie i64", "*(i64*)pArg = nouvelle limite (bornee par [0x1edec2330]) ; *pArg = ancienne ; si [pFile+0x68]!=0 : slot munmap 0x1ef3aacd0([pFile+0x68],[pFile+0x58]) ; queue 0x19e834538(pFile,-1) -> fstat puis aSyscall.mmap(0,len,1,1,fd=[+0x18],0)", "munmap (slot), fstat, aSyscall.mmap (6 args), 0x19e834538"),
 20:  (0x19e7f6e88, "HAS_MOVED",           "vanilla", "sortie int", "stat(zPath [pFile+0x38], &st) ; *pArg = (st_ino != [[pFile+0x10]+8])", "aSyscall.stat (0x1ef3aab08)"),
 34:  (0x19e7f6e48, "LOCK_TIMEOUT",        "vanilla", "entree/sortie int", "[pFile+0x84] = min(*(u32*)pArg, 0x7fffffff) ; *pArg = ancienne valeur", "-"),
 40:  (0x19e7f6cb8, "EXTERNAL_READER",     "vanilla", "sortie int", "*pArg=0 ; si [pFile+0x40]!=0 : fcntl(fd, F_GETLK=0x5c, flock*) puis F_SETLK=7 ; *pArg = (l_type != F_UNLCK=2)", "aSyscall.fcntl (0x1ef3aab50)"),
 43:  (0x19e7f6f90, "NULL_IO",             "vanilla", "ignore", "close(fd=[pFile+0x18]) via slot 0x1ef3aaac0 ; [pFile+0x18] = -1", "aSyscall.close"),
 44:  (0x19e7f6fb0, "BLOCK_ON_CONNECT",    "vanilla", "entree int", "[pFile+0x88] = *(u32*)pArg", "-"),
 101: (0x19e7f70e0, "APPLE replacement SPI (operation)", "Apple prive", "entree u32 (drapeaux)", "lit *(u32*)pArg (bits 0..6 = mode, bit0, bit7) ; 0x19e834c28 (dossier temp confstr) ; 0x19e8371e8(pFile, drapeaux, &out) : sqlite3_open_v2(zPath=[pFile+0x38], flags|6, zVfsName=[pVfs+0x18]), sqlite3_key_v3(db,\"\",[pFile+0xb8],[pFile+0xb0]), BEGIN EXCLUSIVE / PRAGMA journal_mode / COMMIT / file_control ; branches : mkstemp 'tmpsqlitetruncatedbXXXXXX', PRAGMA page_size=1024 / auto_vacuum=0 / journal_mode=wal, lseek, ftruncate, unlink -wal/-journal", "sqlite3_open_v2, sqlite3_key_v3, sqlite3_exec, sqlite3_file_control, mkstemp, lseek, ftruncate, close, unlink, stat, malloc/free"),
 102: (0x19e7f70a0, "APPLE replacement SPI (cle/verif)", "Apple prive", "entree pointeur", "exige pArg non nul ; 0x19e80659c(pArg) = validation d'un pointeur sqlite3* (log 'API call with %s database connection pointer') ; compare la cle ([pFile+0xb0] octets a [pFile+0xb8]) par memcmp ; sinon log 'Replacement SPI only supports encrypted databases when keys match' (rc 0xc0ee)", "memcmp, sqlite3_log, (sqlite3_file_control)"),
 103: (0x19e7f6c54, "APPLE (verif en-tete / reparation)", "Apple prive", "entree u32+pointeur", "w1=*(u32*)pArg, 2e argument = pArg+4 ; queue 0x19e834784(pFile, w1, pArg+4) : pread([pFile+0x18],0x64) teste 'SQLite format 3' ; si en-tete ok -> 0x19e8384b8(...) ; sinon rc 0x1a ; ecrit un statut dans *out", "pread, __platform_strlen, 0x19e8384b8, sqlite3_free, 0x19e8333e4"),
 104: (0x19e7f6e6c, "APPLE (verif repertoire)", "Apple prive", "ignore", "0x19e834af0(pFile) (verifications/access, log '... is not a directory') ; renvoie SQLITE_NOTFOUND (0xc)", "0x19e834af0 (access, os_log, sqlite3_log)"),
 106: (0x19e7f70f0, "APPLE (annule surveillance fd)", "Apple prive", "ignore", "si pFile est unix et [pFile+0x80]<=3 : 0x19e832ff8(pFile+0xa0) (dispatch_source_cancel_and_wait) ; sinon renvoie 1 (SQLITE_ERROR)", "0x19e832ff8 -> __dispatch_is_fork_of_multithreaded_parent, dispatch_source_cancel_and_wait"),
 107: (0x19e7f6ca8, "APPLE (longueur de cle)", "Apple prive", "entree int", "[pFile+0xb0] = *(u32*)pArg", "-"),
 108: (0x19e7f6e3c, "APPLE (pointeur de cle)", "Apple prive", "entree pointeur", "[pFile+0xb8] = pArg", "-"),
 204: (0x19e7f6d70, "APPLE (bit d'etat)", "Apple prive", "sortie int", "*pArg = bit 8 de [pFile+0x1e]", "-"),
}

img = Image()
tbl = img.read(SWITCH_BASE, 204 * 4)
op2case = {}
for i in range(204):
    op2case[i + 1] = SWITCH_PC + struct.unpack_from('<i', tbl, i * 4)[0]

out = os.path.join(REPO, 'agents', 'xfc-scan', 'out', 'ops_table.tsv')
with open(out, 'w') as f:
    f.write("op\tcase\tfamille\tnom\tpArg\tresume\tappels_sensibles\n")
    for op in sorted(T):
        case, name, fam, parg, summ, calls = T[op]
        assert op2case[op] == case, "op %d: table 0x%x != curated 0x%x" % (op, op2case[op], case)
        f.write("%d\t0x%x\t%s\t%s\t%s\t%s\t%s\n" % (op, case, fam, name, parg, summ, calls)) 
    defaults = [op for op in range(1, 205) if op not in T]
    assert all(op2case[o] == 0x19e7f7dbc for o in defaults), "unhandled op not pointing to default"
    f.write("# defaut (SQLITE_NOTFOUND=0xc) : %d ops -> 0x19e7f7dbc\n" % len(defaults))
print("OK: %d ops handled, %d defaut -> %s" % (len(T), 204 - len(T), out))
print("verifie : chaque cas cite == cible de la table de saut 0x19e7f8f38")
