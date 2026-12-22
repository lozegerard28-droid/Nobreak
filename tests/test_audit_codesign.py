#!/usr/bin/env python3
"""Tests de audit_codesign.py — fixtures Mach-O synthétiques (arm64, LE).

Couvre les règles iOS 26+ de docs/p3-trollstore-port.md § 4 :
  GOOD, NO-MAIN (cas ChOma/iPASide), BAD-MAIN (dylib), BAD-ALLOWUNSG,
  ALLOW-OK, CD-VER 0x20200 (cas csd_code_directory_init), ADHOC-sans-CMS,
  NO-EXECSEG, NO-DER (warning), NO-SIG.
"""
import struct
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lab", "scripts"))
from audit_codesign import audit_file  # noqa: E402

import plistlib  # noqa: E402


def be32(v): return struct.pack(">I", v)
def be64(v): return struct.pack(">Q", v)


def make_cd(version=0x20400, flags=0x0, exec_seg_flags=0x1, exec_seg_limit=0x1000,
            ident=b"com.nobreak.test", ent_hash=b"\x11" * 32):
    """Construit un CodeDirectory big-endian conforme (offsets validés sur un
    vrai template App Store : execSeg à 64/72/80)."""
    n_special = 7
    hash_size = 32
    hash_type = 2  # SHA256
    # layout validé sur un vrai template App Store : spare2@40, scatter@44,
    # teamOffset@48, spare3@52, codeLimit64@56, execSeg*@64/72/80
    header_len = 88 if version >= 0x20400 else (52 if version >= 0x20300 else 48)
    ident_off = header_len + n_special * hash_size
    hash_off = ident_off + len(ident) + 1
    n_code = 4
    total = hash_off + n_code * hash_size

    b = bytearray()
    b += be32(0xFADE0C02)          # magic
    b += be32(total)               # length
    b += be32(version)
    b += be32(flags)
    b += be32(hash_off)
    b += be32(ident_off)
    b += be32(n_special)
    b += be32(n_code)
    b += be32(0x1000)              # codeLimit
    b += bytes([hash_size, hash_type, 0, 0x0C])  # hashSize, hashType, platform, pageSize(log2)
    b += be32(0)                   # spare2
    b += be32(0)                   # scatterOffset
    if version >= 0x20300:
        b += be32(0)               # teamOffset
    if version >= 0x20400:
        b += be32(0)               # spare3
        b += be64(0)               # codeLimit64
        b += be64(0)               # execSegBase
        b += be64(exec_seg_limit)  # execSegLimit
        b += be64(exec_seg_flags)  # execSegFlags
    assert len(b) == header_len, (len(b), header_len)
    # special slots (remplissage) : slot -n_special … -1 avant ident
    b += b"\x00" * (n_special * hash_size)
    # remplacement slot -5 (-5*32 depuis hash_off) par un hash d'entitlements
    ent_slot_off = hash_off - 5 * hash_size
    b[ent_slot_off:ent_slot_off + 32] = ent_hash
    # ident + hash slots
    b += ident + b"\x00"
    assert len(b) == hash_off, (len(b), hash_off)
    b += b"\x22" * (n_code * hash_size)
    assert len(b) == total
    return bytes(b)


def make_superblob(slots):
    """slots: list of (type, blob_bytes) — construit le superblob."""
    count = len(slots)
    header_len = 12 + count * 8
    entries = []
    body = b""
    off = header_len
    for stype, blob in slots:
        entries.append((stype, off))
        body += blob
        off += len(blob)
    out = be32(0xFADE0CC0) + be32(header_len + len(body)) + be32(count)
    for stype, eoff in entries:
        out += be32(stype & 0xFFFFFFFF) + be32(eoff)
    return out + body


def make_entitlements_blob(ents):
    payload = plistlib.dumps(ents, fmt=plistlib.FMT_XML)
    return be32(0xFADE7171) + be32(8 + len(payload)) + payload


def make_der_blob():
    return be32(0xFADE7172) + be32(8 + 4) + b"\x30\x02\x01\x01"  # DER minimal factice


def make_requirements_blob():
    # header Requirements (magic 0xfade0c01) + 1 item {type=1, offset=16} + expr factice
    expr = b"\x30\x06\x06\x01\x00\x01\x01"  # DER factice
    count = 1
    item_off = 16
    total = item_off + len(expr)
    return be32(0xFADE0C01) + be32(total) + be32(count) + be32(1) + be32(item_off) + expr


def make_cms_blob():
    # wrapper CMS factice (le contenu n'est pas validé par l'auditeur)
    inner = b"\x30\x82\x00\x04" + b"\x00" * 4
    return be32(0xFADE0B01) + be32(8 + len(inner)) + inner


def make_macho(filetype=0x2, sig_blob=None):
    """Mach-O arm64 minimal avec __TEXT, __LINKEDIT et LC_CODE_SIGNATURE."""
    # Load commands : LC_SEGMENT_64 __TEXT (avec 1 section) + LC_SEGMENT_64 __LINKEDIT + LC_CODE_SIGNATURE
    def seg(name, vmaddr, vmsize, fileoff, filesize, nsects, sections=b""):
        cmd = struct.pack("<II", 0x19, 72 + len(sections))
        cmd += name.ljust(16, b"\x00")
        cmd += struct.pack("<QQQQ", vmaddr, vmsize, fileoff, filesize)
        cmd += struct.pack("<IIII", 7, 7, nsects, 0)  # maxprot, initprot, nsects, flags
        cmd += sections
        return cmd

    def section(sectname, segname, addr, size, offset):
        # section_64 = 16+16+addr8+size8+8×u32 = 80 octets
        return (sectname.ljust(16, b"\x00") + segname.ljust(16, b"\x00")
                + struct.pack("<QQIIIIIIII", addr, size, offset, 0, 0, 0, 0, 0, 0, 0))

    # Layout fichier :
    #  0x0000 header (32)
    #  0x0020 LCs
    #  puis contenu __TEXT (1 page), puis signature, puis padding __LINKEDIT
    text_sect = section(b"__text", b"__TEXT", 0x1000, 16, 0)
    # on place : header+lcs d'abord, on calcule après
    lcs_without_cs = None  # rempli plus bas
    # bloc de code factice
    text_content = b"\x00\x00\x80\xd2" * 4  # mov x0,#0 x4

    # Ordre : [header][LC_TEXT][LC_LINKEDIT][LC_CS][text][align][sig][pad]
    # sizes connus à l'avance :
    lc_text_size = 72 + 80
    lc_link_size = 72
    lc_cs_size = 16
    lcs_size = lc_text_size + lc_link_size + lc_cs_size
    header_size = 32
    text_fileoff = header_size + lcs_size
    sig_fileoff = text_fileoff + len(text_content)
    if sig_blob is None:
        sig_size = 0
    else:
        sig_size = len(sig_blob)
    linkedit_fileoff = sig_fileoff
    linkedit_filesize = sig_size

    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, filetype, 3, lcs_size, 0, 0)
    lc_text = seg(b"__TEXT", 0x100000000, 0x4000, 0, text_fileoff + len(text_content), 1, text_sect)
    lc_link = seg(b"__LINKEDIT", 0x100004000, 0x4000, linkedit_fileoff, linkedit_filesize, 0)
    lc_cs = struct.pack("<IIII", 0x1D, lc_cs_size, sig_fileoff, sig_size)

    out = header + lc_text + lc_link + lc_cs
    assert len(out) == text_fileoff, (len(out), text_fileoff)
    out += text_content
    if sig_blob:
        out += sig_blob
    return out


def build(path, filetype=0x2, version=0x20400, cd_flags=0x0, exec_seg_flags=0x1,
          exec_seg_limit=0x1000, ents=None, with_der=True, with_req=True,
          with_cms=True, with_sig=True):
    slots = [(0, make_cd(version=version, flags=cd_flags,
                         exec_seg_flags=exec_seg_flags, exec_seg_limit=exec_seg_limit))]
    if with_req:
        slots.append((2, make_requirements_blob()))
    if ents is not None:
        slots.append((5, make_entitlements_blob(ents)))
        if with_der:
            slots.append((7, make_der_blob()))
    if with_cms:
        slots.append((0x10000, make_cms_blob()))
    sig = make_superblob(slots) if with_sig else None
    data = make_macho(filetype=filetype, sig_blob=sig)
    with open(path, "wb") as f:
        f.write(data)
    return path


def codes(res):
    """Extrait les codes de '[FAIL CODE] message' → ['CODE', ...]."""
    out = []
    for l in res.fails:
        tag = l.split("]")[0].lstrip("[")
        parts = tag.split()
        out.append(parts[1] if len(parts) > 1 else parts[0])
    return out


def test_good_app(tmp_path):
    p = build(str(tmp_path / "good"), ents={"get-task-allow": False},
              exec_seg_flags=0x1)
    r = audit_file(p)
    assert not r.fails, r.fails


def test_no_main_binary(tmp_path):
    # le cas ChOma/iPASide : MH_EXECUTE, entitlements, execSegFlags=0x0
    p = build(str(tmp_path / "nomain"), ents={"get-task-allow": True},
              exec_seg_flags=0x0, exec_seg_limit=0x1000)
    r = audit_file(p)
    assert "NO-MAIN" in codes(r), r.fails


def test_dylib_with_main(tmp_path):
    p = build(str(tmp_path / "dylib"), filetype=0x6, ents=None,
              exec_seg_flags=0x1)
    r = audit_file(p)
    assert "BAD-MAIN" in codes(r), r.fails


def test_allow_unsigned_without_entitlement(tmp_path):
    p = build(str(tmp_path / "allowbad"), ents={"foo": True},
              exec_seg_flags=0x1 | 0x10)
    r = audit_file(p)
    assert "BAD-ALLOWUNSG" in codes(r), r.fails


def test_allow_unsigned_with_get_task_allow(tmp_path):
    p = build(str(tmp_path / "allowok"), ents={"get-task-allow": True},
              exec_seg_flags=0x1 | 0x10)
    r = audit_file(p)
    assert not r.fails, r.fails


def test_old_cd_version_choma(tmp_path):
    # exactement ce que produit csd_code_directory_init : 0x20200, sans execSeg
    p = build(str(tmp_path / "oldcd"), version=0x20200, ents={"x": True},
              exec_seg_flags=0x0, exec_seg_limit=0)
    r = audit_file(p)
    cs = codes(r)
    assert "CD-VER" in cs, r.fails
    # en 0x20200 les règles execSeg ne s'appliquent pas (champs absents)
    assert "NO-MAIN" not in cs


def test_adhoc_no_cms_ok(tmp_path):
    p = build(str(tmp_path / "adhoc"), cd_flags=0x2, ents={"get-task-allow": False},
              exec_seg_flags=0x1, with_cms=False)
    r = audit_file(p)
    assert not r.fails, r.fails


def test_non_adhoc_no_cms_fail(tmp_path):
    p = build(str(tmp_path / "nocms"), cd_flags=0x0, ents={"a": True},
              exec_seg_flags=0x1, with_cms=False)
    r = audit_file(p)
    assert "NO-CMS" in codes(r), r.fails


def test_zero_execseg_limit(tmp_path):
    p = build(str(tmp_path / "nolimit"), ents={"a": True},
              exec_seg_flags=0x1, exec_seg_limit=0)
    r = audit_file(p)
    assert "NO-EXECSEG" in codes(r), r.fails


def test_no_signature(tmp_path):
    p = build(str(tmp_path / "nosig"), with_sig=False, ents=None)
    # with_sig=False → pas de LC utile : sig_size=0
    r = audit_file(p)
    assert "NO-SIG" in codes(r), r.fails


def test_missing_der_warn_not_fail(tmp_path):
    p = build(str(tmp_path / "noderr"), ents={"a": True}, with_der=False)
    r = audit_file(p)
    assert not r.fails, r.fails
    assert any("NO-DER" in w for w in r.warns), r.warns
