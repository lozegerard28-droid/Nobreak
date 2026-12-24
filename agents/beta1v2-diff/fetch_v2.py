#!/usr/bin/env python3
"""Télécharge les composants iPhone14,2 de iOS 27.4 bêta 1 v2 (24D5036l) via HTTP range.

Source : IPSW officiel Apple (mêmes principes que lab/scripts/fetch_13pro_parts.py).
Ne télécharge pas tout l'IPSW (11,68 Go) : seuls kernelcache, SPTM et TXM sont lus.

Usage : /tmp/sandbox-diff/venv/bin/python agents/beta1v2-diff/fetch_v2.py [outdir]
  (venv avec remotezip + lzfse ; sortie par défaut /tmp/beta1v2-diff/fw)
"""
import hashlib
import os
import sys
import time
from remotezip import RemoteZip

TAG = "27.4b1v2-24D5036l"
URL = ("https://updates.cdn-apple.com/2026WinterSeed/"
       "262ccad9-7c06-416e-8d7f-89c2501b9a4e/iPhone14,2_27.4_24D5036l_Restore.ipsw")
MEMBERS = [
    "Firmware/sptm.t8110.release.im4p",
    "Firmware/txm.iphoneos.release.im4p",
    "kernelcache.release.iphone14",
]
IPSW_SHA256_EXPECTED = "28ecd2f87e6c4b3efc1a85625e18313311f98ebcfa86358806c5d8ca82de6a41"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/beta1v2-diff/fw"
    outdir = os.path.join(out, TAG)
    os.makedirs(outdir, exist_ok=True)
    t0 = time.time()
    with RemoteZip(URL) as z:
        for m in MEMBERS:
            dest = os.path.join(outdir, os.path.basename(m))
            if os.path.exists(dest) and os.path.getsize(dest) > 0:
                print("déjà présent", dest, os.path.getsize(dest), flush=True)
                continue
            print("téléchargement", TAG, m, "...", flush=True)
            n = 0
            with z.open(m) as src, open(dest + ".part", "wb") as dst:
                while True:
                    b = src.read(1 << 20)
                    if not b:
                        break
                    dst.write(b)
                    n += len(b)
                    if n % (8 << 20) < (1 << 20):
                        print("  ", n >> 20, "Mio", flush=True)
            os.replace(dest + ".part", dest)
            print("ok", dest, n, "octets en %.1fs" % (time.time() - t0), flush=True)
    for m in MEMBERS:
        p = os.path.join(outdir, os.path.basename(m))
        print(sha256(p), p, flush=True)


if __name__ == "__main__":
    main()
