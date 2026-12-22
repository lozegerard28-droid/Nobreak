#!/usr/bin/env python3
"""Télécharge les parties utiles des IPSW iPhone 13 Pro (iPhone14,2).

Ne télécharge pas tout l'IPSW (11 Go) : seuls SPTM, TXM et le kernelcache
sont lus à distance dans l'archive ZIP officielle Apple (lab/13pro/).

Usage : python3 lab/scripts/fetch_13pro_parts.py   (remotezip requis ; sortie dans lab/13pro/)
"""
import hashlib
import os
from remotezip import RemoteZip

BASE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.normpath(os.path.join(BASE, "..", "13pro"))

TARGETS = {
    "27.3.1-24C101": {
        "url": "https://updates.cdn-apple.com/2026FallFCS/528f0d6b-8fd5-4dbf-9ae2-d4ba944ba416/iPhone14,2_27.3.1_24C101_Restore.ipsw",
        "members": [
            "Firmware/sptm.t8110.release.im4p",
            "Firmware/txm.iphoneos.release.im4p",
            "kernelcache.release.iphone14",
        ],
    },
    "27.3-24C69": {
        "url": "https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw",
        "members": [
            "Firmware/sptm.t8110.release.im4p",
            "Firmware/txm.iphoneos.release.im4p",
            "kernelcache.release.iphone14",
        ],
    },
    "27.2.1-24B156": {
        "url": "https://updates.cdn-apple.com/2026FallFCS/80225b56-9d95-4c5c-b19d-e0840380c258/iPhone14,2_27.2.1_24B156_Restore.ipsw",
        "members": [
            "Firmware/sptm.t8110.release.im4p",
            "Firmware/txm.iphoneos.release.im4p",
            "kernelcache.release.iphone14",
        ],
    },
    "27.4b1-24D5036h": {
        "url": "https://updates.cdn-apple.com/2026WinterSeed/53988e74-0291-4f2e-89ef-ac4f9144203e/iPhone14,2_27.4_24D5036h_Restore.ipsw",
        "members": [
            "Firmware/sptm.t8110.release.im4p",
            "Firmware/txm.iphoneos.release.im4p",
            "kernelcache.release.iphone14",
        ],
    },
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    sums = []
    for tag, cfg in TARGETS.items():
        outdir = os.path.join(OUT, tag)
        os.makedirs(outdir, exist_ok=True)
        with RemoteZip(cfg["url"]) as z:
            for member in cfg["members"]:
                dest = os.path.join(outdir, os.path.basename(member))
                if os.path.exists(dest) and os.path.getsize(dest) > 0:
                    print("déjà présent :", dest)
                else:
                    with z.open(member) as src, open(dest, "wb") as dst:
                        while True:
                            chunk = src.read(1 << 20)
                            if not chunk:
                                break
                            dst.write(chunk)
                    print("téléchargé :", dest)
                sums.append(f"{sha256(dest)}  {tag}/{os.path.basename(dest)}")
    with open(os.path.join(OUT, "SHA256SUMS"), "w") as f:
        f.write("\n".join(sums) + "\n")
    print("\n".join(sums))


if __name__ == "__main__":
    main()
