#!/usr/bin/env python3
# audit_codesign.py — Auditeur de signature iOS 26+/27 (règles P3/T4)
#
# Règles vérifiées (sources primaires — cf. docs/p3-trollstore-port.md §4) :
#  - MH_EXECUTE (binaire principal d'app OU d'.appex) : execSegFlags doit
#    porter CS_EXECSEG_MAIN_BINARY (0x1) — sinon AMFI tue au lancement sur
#    iOS 26+ ("has entitlements but is not a main binary", issue iPASide #20)
#  - Frameworks/dylibs (MH_DYLIB/MH_BUNDLE) : 0x1 INTERDIT
#  - CS_EXECSEG_ALLOW_UNSIGNED (0x10) : uniquement si entitlements
#    get-task-allow=true ou run-unsigned-code=true (sinon iOS 26 refuse
#    l'installation — doc GoSigner)
#  - CD version >= 0x20400 obligatoire (execSeg* introduits à 0x20400 ;
#    l'API ChOma csd_code_directory_init produit du 0x20200 sans execSeg)
#  - execSegLimit != 0 sur MH_EXECUTE (ldid le renseigne toujours)
#  - Slot DER entitlements recommandé si entitlements XML présents
#  - CMS (slot 0x10000) exigé sauf signature ad-hoc (CS_ADHOC = 0x2)
#
# Usage : audit_codesign.py <fichier Mach-O ou .app/.appex dans un binaire>
#         (les tranches fat sont auditées une à une)
# Exit : 0 = aucun FAIL (warnings possibles), 1 = au moins un FAIL
#
# Limites : vérifie la STRUCTURE et les règles de flags, pas l'intégrité
# cryptographique (hashes de pages, chaîne CMS) — pour ça, validation
# système (codesign/AMFI).

import struct
import sys
import plistlib

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01  # CMS

CS_ADHOC = 0x2
CS_EXECSEG_MAIN_BINARY = 0x1
CS_EXECSEG_ALLOW_UNSIGNED = 0x10

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
MH_EXECUTE = 0x2
MH_DYLIB = 0x6
MH_BUNDLE = 0x8

SLOT_CODEDIRECTORY = 0
SLOT_REQUIREMENTS = 2
SLOT_ENTITLEMENTS = 5
SLOT_DER_ENTITLEMENTS = 7
SLOT_ALTERNATE_CD = 0x1000
SLOT_SIGNATURE = 0x10000

FILETYPE_NAMES = {MH_EXECUTE: "MH_EXECUTE", MH_DYLIB: "MH_DYLIB", MH_BUNDLE: "MH_BUNDLE"}


class Result:
    def __init__(self):
        self.fails = []
        self.warns = []
        self.info = []

    def fail(self, code, msg):
        self.fails.append(f"[FAIL {code}] {msg}")

    def warn(self, code, msg):
        self.warns.append(f"[WARN {code}] {msg}")

    def note(self, msg):
        self.info.append(msg)


def parse_slices(data):
    """Yield (offset, size, is64) pour chaque tranche d'un Mach-O (thin ou fat)."""
    if len(data) < 8:
        return
    magic = struct.unpack(">I", data[:4])[0]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        narch = struct.unpack(">I", data[4:8])[0]
        off = 8
        for _ in range(narch):
            if magic == FAT_MAGIC:
                # cputype, cpusub, offset, size, align
                _, _, offset, size, _ = struct.unpack(">IIIII", data[off:off + 20])
                off += 20
            else:
                _, _, offset, size, _ = struct.unpack(">IIQQI", data[off:off + 32])
                off += 32
            yield offset, size
    else:
        yield 0, len(data)


def parse_cd(blob, res, label):
    """Parse un CodeDirectory (big-endian). Retourne un dict ou None."""
    if len(blob) < 44:
        res.fail("CD-LEN", f"{label}: CodeDirectory trop court ({len(blob)} o)")
        return None
    magic, length, version, flags = struct.unpack(">IIII", blob[0:16])
    if magic != CSMAGIC_CODEDIRECTORY:
        res.fail("CD-MAGIC", f"{label}: magic 0x{magic:08x} != 0x{CSMAGIC_CODEDIRECTORY:08x}")
        return None
    hash_offset, ident_offset, n_special, n_code = struct.unpack(">IIII", blob[16:32])
    code_limit = struct.unpack(">I", blob[32:36])[0]
    hash_size, hash_type, platform, page_size = blob[36:40]

    cd = {
        "version": version, "flags": flags, "hashType": hash_type,
        "nSpecial": n_special, "nCode": n_code, "codeLimit": code_limit,
        "execSegBase": 0, "execSegLimit": 0, "execSegFlags": 0,
        "ident": None,
    }
    if ident_offset < len(blob):
        end = blob.find(b"\x00", ident_offset)
        if end != -1:
            cd["ident"] = blob[ident_offset:end].decode("utf-8", "replace")

    if version >= 0x20400:
        if len(blob) < 88:
            res.fail("CD-LEN", f"{label}: version 0x{version:x} mais blob trop court pour execSeg ({len(blob)} o)")
            return cd
        cd["execSegBase"], cd["execSegLimit"], cd["execSegFlags"] = struct.unpack(">QQQ", blob[64:88])
    return cd


def audit_slice(data, offset, size, res, label):
    sl = data[offset:offset + size]
    if len(sl) < 32:
        res.fail("MACHO", f"{label}: tranche trop courte")
        return
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack(
        "<IIIIIIII", sl[0:32])
    if magic != MH_MAGIC_64:
        res.fail("MACHO", f"{label}: magic 0x{magic:08x} != 0x{MH_MAGIC_64:08x} (seul arm64e/arm64 64-bit supporté)")
        return
    ft_name = FILETYPE_NAMES.get(filetype, f"filetype={filetype}")
    res.note(f"{label}: {ft_name}, {ncmds} load commands")

    # Parcours des load commands
    lc_off = 32
    sig_off = sig_size = None
    for _ in range(ncmds):
        if lc_off + 8 > len(sl):
            res.fail("LC", f"{label}: load commands tronqués")
            return
        cmd, cmdsize = struct.unpack("<II", sl[lc_off:lc_off + 8])
        if cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                res.fail("LC-CS", f"{label}: LC_CODE_SIGNATURE taille invalide")
                return
            sig_off, sig_size = struct.unpack("<II", sl[lc_off + 8:lc_off + 16])
        lc_off += cmdsize
        if cmdsize == 0:
            res.fail("LC", f"{label}: cmdsize=0 ( boucle évitée )")
            return

    if sig_off is None or sig_size == 0:
        res.fail("NO-SIG", f"{label}: pas de LC_CODE_SIGNATURE (ou taille 0) — iOS refuse au lancement")
        return
    if sig_off + sig_size > len(sl):
        res.fail("SIG-RANGE", f"{label}: signature hors tranche (off=0x{sig_off:x} size=0x{sig_size:x})")
        return
    superblob = sl[sig_off:sig_off + sig_size]

    if len(superblob) < 12:
        res.fail("SB-LEN", f"{label}: superblob trop court")
        return
    sb_magic, sb_len, sb_count = struct.unpack(">III", superblob[0:12])
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        res.fail("SB-MAGIC", f"{label}: superblob magic 0x{sb_magic:08x}")
        return

    slots = {}
    for i in range(sb_count):
        eoff = 12 + i * 8
        if eoff + 8 > len(superblob):
            res.fail("SB-IDX", f"{label}: index superblob tronqué")
            return
        stype, soff = struct.unpack(">II", superblob[eoff:eoff + 8])
        slots[stype] = soff

    def slot_blob(t):
        if t not in slots:
            return None
        soff = slots[t]
        if soff + 8 > len(superblob):
            return None
        _, blen = struct.unpack(">II", superblob[soff:soff + 8])
        if soff + blen > len(superblob):
            return None
        return superblob[soff:soff + blen]

    res.note(f"{label}: slots présents = {sorted('0x%x' % s for s in slots)}")

    # --- CodeDirectory principal
    cd_blob = slot_blob(SLOT_CODEDIRECTORY)
    if cd_blob is None:
        res.fail("NO-CD", f"{label}: slot CodeDirectory absent")
        return
    cd = parse_cd(cd_blob, res, label)
    if cd is None:
        return
    res.note(f"{label}: CD version=0x{cd['version']:x} flags=0x{cd['flags']:x} "
             f"ident={cd['ident']!r} execSegFlags=0x{cd['execSegFlags']:x} "
             f"execSegLimit=0x{cd['execSegLimit']:x}")

    # --- F2 : version >= 0x20400
    if cd["version"] < 0x20400:
        res.fail("CD-VER", f"{label}: CD version 0x{cd['version']:x} < 0x20400 — champs execSeg absents "
                           f"(cas typique csd_code_directory_init de ChOma) ; iOS 26+ exige 0x20400+")

    esf = cd["execSegFlags"]
    is_exec = filetype == MH_EXECUTE

    # --- F3/F4 : MAIN_BINARY
    if is_exec and cd["version"] >= 0x20400 and not (esf & CS_EXECSEG_MAIN_BINARY):
        res.fail("NO-MAIN", f"{label}: MH_EXECUTE sans CS_EXECSEG_MAIN_BINARY (execSegFlags=0x{esf:x}) "
                            f"— AMFI iOS 26+ tue au lancement")
    if not is_exec and (esf & CS_EXECSEG_MAIN_BINARY):
        res.fail("BAD-MAIN", f"{label}: {ft_name} porte CS_EXECSEG_MAIN_BINARY — interdit "
                             f"pour un framework/dylib")

    # --- F5 : ALLOW_UNSIGNED conditionnel
    ent_blob = slot_blob(SLOT_ENTITLEMENTS)
    ents = {}
    if ent_blob is not None and len(ent_blob) >= 8:
        emagic, elen = struct.unpack(">II", ent_blob[0:8])
        if emagic != CSMAGIC_EMBEDDED_ENTITLEMENTS:
            res.warn("ENT-MAGIC", f"{label}: magic entitlements 0x{emagic:08x} inattendu")
        else:
            try:
                ents = plistlib.loads(ent_blob[8:elen])
            except Exception as e:
                res.warn("ENT-PARSE", f"{label}: entitlements illisibles ({e})")
    if esf & CS_EXECSEG_ALLOW_UNSIGNED:
        if not (ents.get("get-task-allow") is True or ents.get("run-unsigned-code") is True):
            res.fail("BAD-ALLOWUNSG", f"{label}: CS_EXECSEG_ALLOW_UNSIGNED (0x10) sans get-task-allow/"
                                      f"run-unsigned-code — iOS 26 refuse l'installation")

    # --- F6 : execSegLimit sur MH_EXECUTE
    if is_exec and cd["version"] >= 0x20400 and cd["execSegLimit"] == 0:
        res.fail("NO-EXECSEG", f"{label}: execSegLimit=0 sur MH_EXECUTE — segment exécutable non déclaré")
    if is_exec and cd["version"] >= 0x20400:
        if cd["execSegBase"] + cd["execSegLimit"] > size:
            res.warn("EXECSEG-RANGE", f"{label}: execSegBase+Limit (0x{cd['execSegBase']+cd['execSegLimit']:x}) "
                                      f"dépasse la taille de tranche (0x{size:x})")

    # --- W1 : DER entitlements recommandé
    if ent_blob is not None and SLOT_DER_ENTITLEMENTS not in slots:
        res.warn("NO-DER", f"{label}: entitlements XML sans slot DER (slot 7) — recommandé sur iOS 26+")

    # --- F6b : CMS exigé sauf adhoc
    adhoc = bool(cd["flags"] & CS_ADHOC)
    if not adhoc and SLOT_SIGNATURE not in slots:
        res.fail("NO-CMS", f"{label}: pas de slot CMS/signature (0x10000) et signature non ad-hoc "
                           f"(CS_ADHOC absent)")
    if adhoc:
        res.note(f"{label}: signature AD-HOC (CS_ADHOC) — CMS non requis")

    # --- W2 : requirements
    req_blob = slot_blob(SLOT_REQUIREMENTS)
    if req_blob is None:
        res.warn("NO-REQ", f"{label}: blob Requirements absent")
    else:
        # Heuristique GoSigner : chaînes DER PRINTABLESTRING (0x13) au lieu de
        # UTF8STRING (0x0C) dans les requirements → refus silencieux iOS 26+
        if b"\x13" in req_blob[8:]:
            res.warn("REQ-PRINTABLE", f"{label}: octet 0x13 (PRINTABLESTRING) détecté dans Requirements "
                                      f"— vérifier manuellement (les chaînes doivent être UTF8STRING 0x0C)")


def audit_file(path):
    res = Result()
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        res.fail("IO", f"lecture impossible: {e}")
        return res
    slices = list(parse_slices(data))
    if not slices:
        res.fail("MACHO", "format inconnu")
        return res
    for i, (off, sz) in enumerate(slices):
        label = f"slice[{i}]" if len(slices) > 1 else "bin"
        audit_slice(data, off, sz, res, label)
    return res


def main(argv):
    if len(argv) < 2:
        print(__doc__ or "usage: audit_codesign.py <mach-o>")
        print("usage: audit_codesign.py <fichier Mach-O>")
        return 2
    rc = 0
    for path in argv[1:]:
        res = audit_file(path)
        print(f"=== {path} ===")
        for line in res.info:
            print(f"  {line}")
        for line in res.warns:
            print(f"  {line}")
        for line in res.fails:
            print(f"  {line}")
        verdict = "FAIL" if res.fails else ("PASS (avec warnings)" if res.warns else "PASS")
        print(f"  => {verdict}")
        if res.fails:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
