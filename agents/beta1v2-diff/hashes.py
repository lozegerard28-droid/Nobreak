#!/usr/bin/env python3
"""Table de hachages des composants pour 27.3 (24C69), 24D5036h et 24D5036l (v2).

Usage : python3 hashes.py <27.3 kernelcache.bin> <24D5036h kernelcache.bin> <24D5036l kernelcache.bin>
  [<dir 24D5036l> ...]
Affiche : sha256 des sections exécutables (initprot & 4) de quelques entrées, taille, nb de fonctions.
S'appuie sur agents/kernel-274-diff/parse_fileset.py (lecture seule).
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "kernel-274-diff")))
import parse_fileset as pf  # noqa: E402

WANT = [
    "com.apple.kernel",
    "com.apple.kext.CoreTrust",
    "com.apple.driver.AppleMobileFileIntegrity",
    "com.apple.iokit.IOHIDFamily",
    "com.apple.security.sandbox",
    "com.apple.driver.AppleSEPManager",
]


def text_info(data, info):
    h = hashlib.sha256()
    n = 0
    for seg in info["segs"]:
        if seg["initprot"] & 4 and seg["filesize"]:
            h.update(data[seg["fileoff"]:seg["fileoff"] + seg["filesize"]])
            n += seg["filesize"]
    return h.hexdigest(), n, len(info["func_starts"])


def main():
    names = ["27.3-24C69", "27.4b1-24D5036h", "27.4b1v2-24D5036l"][: len(sys.argv) - 1]
    for name, path in zip(names, sys.argv[1:]):
        data = open(path, "rb").read()
        top = pf.parse_macho(data, 0)
        m = {n: fo for n, _, fo in top["entries"]}
        print("== %s  uuid=%s  entries=%d" % (name, top["uuid"], len(top["entries"])))
        for w in WANT:
            info = pf.parse_macho(data, m[w])
            sha, n, nf = text_info(data, info)
            print("  %-46s text=%s taille=%8d funcs=%d" % (w, sha[:16], n, nf))


if __name__ == "__main__":
    main()
