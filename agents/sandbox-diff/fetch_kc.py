#!/usr/bin/env python3
"""Télécharge uniquement kernelcache.release.iphone14 (27.3 et 27.4b1) via range HTTP.
Usage : /tmp/sandbox-diff/venv/bin/python agents/sandbox-diff/fetch_kc.py
"""
import os
from remotezip import RemoteZip

URLS = {
    "27.3-24C69": "https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw",
    "27.4b1-24D5036h": "https://updates.cdn-apple.com/2026WinterSeed/53988e74-0291-4f2e-89ef-ac4f9144203e/iPhone14,2_27.4_24D5036h_Restore.ipsw",
}
OUT = "/tmp/sandbox-diff/kc"
MEMBER = "kernelcache.release.iphone14"

for tag, url in URLS.items():
    os.makedirs(os.path.join(OUT, tag), exist_ok=True)
    dest = os.path.join(OUT, tag, MEMBER)
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        print("déjà présent", dest); continue
    print("ouverture", tag, flush=True)
    with RemoteZip(url) as z:
        with z.open(MEMBER) as src, open(dest + ".part", "wb") as dst:
            n = 0
            while True:
                c = src.read(1 << 20)
                if not c: break
                dst.write(c); n += len(c)
                if n % (16 << 20) < (1 << 20):
                    print(tag, n >> 20, "Mio", flush=True)
    os.rename(dest + ".part", dest)
    print("ok", dest, os.path.getsize(dest), flush=True)
