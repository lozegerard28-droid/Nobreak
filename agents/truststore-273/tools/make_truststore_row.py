#!/usr/bin/env python3
"""make_truststore_row.py - build the TrustStore.sqlite3 row for a root CA.

Input : a DER-encoded X.509 certificate (self-signed root).
Output: the sha256, subj, tset, data values expected by trustd in
        /private/var/protected/trustd/private/TrustStore.sqlite3
        (schema v2: tsettings(sha256, subj, tset, data, uuid)), plus the SQL.

Facts used (see RAPPORT.md):
  * sha256 = SHA-256 of the DER certificate
  * subj   = DER content of the certificate's Subject SEQUENCE (the RDN SETs,
             without the outer SEQUENCE tag+length)  [checked on the iOS 16.2 dump]
  * tset   = XML plist of a CFArray of CFDictionary trust settings.
             Empty array  -> "always trust this certificate" (Apple doc
             SecTrustSettingsCopyTrustSettings; OSS trustd: unrestricted anchor
             for a self-signed cert). Explicit form: [{"kSecTrustSettingsResult": 1}]
             with TrustRoot = 1.
  * data   = DER certificate
  * uuid   = 16-byte UUID of uid 282 (_trustd, TRUSTD_ROLE_ACCOUNT): device
             specific, to be read on the device (see RAPPORT.md).
"""
import argparse, hashlib, sys

TSET_EMPTY = ('<?xml version="1.0" encoding="UTF-8"?>\n'
              '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
              '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
              '<plist version="1.0">\n<array/>\n</plist>\n')
TSET_TRUSTROOT = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                  '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                  '<plist version="1.0">\n<array>\n<dict>\n'
                  '<key>kSecTrustSettingsResult</key>\n<integer>1</integer>\n'
                  '</dict>\n</array>\n</plist>\n')

def der_tlv(data, off):
    """Return (tag, header_len, content_len, content_off, end)."""
    tag = data[off]
    l = data[off + 1]; h = 2
    if l & 0x80:
        n = l & 0x7f
        l = int.from_bytes(data[off + 2:off + 2 + n], 'big'); h += n
    return tag, h, l, off + h, off + h + l

def cert_subject_content(der):
    tag, h, l, c, _ = der_tlv(der, 0)                 # Certificate SEQUENCE
    assert tag == 0x30
    tag, h, l, c, _ = der_tlv(der, c)                 # TBSCertificate SEQUENCE
    assert tag == 0x30
    tag, h, l, c, e = der_tlv(der, c)                 # [0] version (optional)
    if tag != 0xA0:
        c = c - h                                  # no version: rewind
    else:
        c = e
    tag, h, l, c, e = der_tlv(der, c); assert tag == 0x02; c = e   # serial
    tag, h, l, c, e = der_tlv(der, c); assert tag == 0x30; c = e   # signature
    tag, h, l, c, e = der_tlv(der, c); assert tag == 0x30; c = e   # issuer
    tag, h, l, c, e = der_tlv(der, c); assert tag == 0x30; c = e   # validity
    tag, h, l, c, e = der_tlv(der, c); assert tag == 0x30          # subject
    return der[c:e]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('cert', help='root certificate, DER')
    ap.add_argument('--tset', choices=['empty', 'trustroot'], default='trustroot')
    ap.add_argument('--uuid-hex', default=None,
                    help='32 hex digits: UUID of uid 282 on the device (optional)')
    ap.add_argument('--sql', action='store_true')
    a = ap.parse_args()
    der = open(a.cert, 'rb').read()
    sha = hashlib.sha256(der).digest()
    subj = cert_subject_content(der)
    tset = (TSET_TRUSTROOT if a.tset == 'trustroot' else TSET_EMPTY).encode()
    print('data   len=%d' % len(der))
    print('sha256 = %s' % sha.hex())
    print('subj   = %s' % subj.hex())
    print('tset   = %d bytes (%s)' % (len(tset), a.tset))
    if a.sql:
        uuid = "X'%s'" % a.uuid_hex if a.uuid_hex else "X'<UUID_uid_282>'"
        print()
        print("-- run with sqlite3 against TrustStore.sqlite3 (schema v2, uuid column):")
        print("INSERT OR REPLACE INTO tsettings(sha256,subj,tset,data,uuid) VALUES(")
        print("  X'%s'," % sha.hex())
        print("  X'%s'," % subj.hex())
        print("  X'%s'," % tset.hex())
        print("  X'%s'," % der.hex())
        print("  %s);" % uuid)
        print("-- schema v1 (no uuid column, PK sha256):")
        print("INSERT OR REPLACE INTO tsettings(sha256,subj,tset,data) VALUES(X'%s',X'%s',X'%s',X'%s');"
              % (sha.hex(), subj.hex(), tset.hex(), der.hex()))

if __name__ == '__main__':
    main()
