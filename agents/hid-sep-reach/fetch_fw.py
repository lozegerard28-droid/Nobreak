#!/usr/bin/env python3
"""Télécharge kernelcache.release.iphone14 (27.3 et 27.4b1) via remotezip dans /tmp/hid-sep-reach/fw.

Usage : /tmp/hid-sep-reach/venv/bin/python agents/hid-sep-reach/fetch_fw.py [tag ...]
  (venv : pip install remotezip lzfse capstone)
"""
import os, sys, time
from remotezip import RemoteZip

OUT = "/tmp/hid-sep-reach/fw"
TARGETS = {
    "27.3-24C69": "https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw",
    "27.4b1-24D5036h": "https://updates.cdn-apple.com/2026WinterSeed/53988e74-0291-4f2e-89ef-ac4f9144203e/iPhone14,2_27.4_24D5036h_Restore.ipsw",
}
MEMBERS = ["kernelcache.release.iphone14"]


def main():
    only = sys.argv[1:] or list(TARGETS)
    os.makedirs(OUT, exist_ok=True)
    for tag in only:
        url = TARGETS[tag]
        outdir = os.path.join(OUT, tag)
        os.makedirs(outdir, exist_ok=True)
        t0 = time.time()
        with RemoteZip(url) as z:
            for m in MEMBERS:
                dest = os.path.join(outdir, os.path.basename(m))
                if os.path.exists(dest) and os.path.getsize(dest) > 0:
                    print("déjà présent", dest, os.path.getsize(dest), flush=True)
                    continue
                print("téléchargement", tag, m, "...", flush=True)
                n = 0
                with z.open(m) as src, open(dest + ".part", "wb") as dst:
                    while True:
                        b = src.read(1 << 20)
                        if not b:
                            break
                        dst.write(b)
                        n += len(b)
                os.replace(dest + ".part", dest)
                print("ok", dest, n, "octets en %.1fs" % (time.time() - t0), flush=True)
        print(tag, "terminé en %.1fs" % (time.time() - t0), flush=True)


if __name__ == "__main__":
    main()
