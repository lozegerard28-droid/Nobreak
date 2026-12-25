#!/usr/bin/env python3
"""scan_exec_any.py - answer: does ANY library we extracted hold a signed
pointer (any key / addrDiv / diversity / bind) to an exec-capable function
(system, posix_spawn, execve, mprotect, dlopen, pthread_create, ...)?

Scans every *auth* word (auth=1, bind=0) in the data sections of the 42 dsc
images, resolves the target to the nearest symbol of its text owner, and
prints the words whose symbol matches EXEC_RE, with the slot's key/addrDiv/
diversity so we can say whether it would have been usable (key=IA, div=0).

Output: out/exec_targets_any_div.txt
"""
import collections
import glob
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import analyze_universe as A  # noqa: E402
import scan_signed as S  # noqa: E402

OUT = os.path.join(AGENT, "out")


def main():
    libs = []
    seen = set()
    for d in S.__dict__.get("DSC_DIRS", ["/tmp/plainptr-scan/dsc", "/tmp/universe2/dsc"]):
        pass
    paths = []
    for d in ("/tmp/plainptr-scan/dsc", "/tmp/universe2/dsc"):
        paths += sorted(glob.glob(os.path.join(d, "*")))
    paths.append("/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
    for p in paths:
        if not os.path.isfile(p) or os.path.getsize(p) < 4096:
            continue
        import hashlib
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        lib = S.load_lib(p)
        if lib and lib["secs"]:
            libs.append(lib)
    text = []
    for lib in libs:
        for (a, b) in lib["text"]:
            text.append((a, b, lib["name"]))
    sorted_syms = {lib["name"]: sorted(lib["syms"].items()) for lib in libs}

    owner_of = S.find_text_owner
    stats = collections.Counter()
    hits = []
    for lib in libs:
        data = lib["data"]
        for s in lib["secs"]:
            if s["seg"] in ("__TEXT", "__LINKEDIT") or not s["size"] or not s["off"]:
                continue
            blob = data[s["off"]:s["off"] + s["size"]]
            n = min(len(blob), s["size"]) & ~7
            for off in range(0, n, 8):
                q = struct.unpack_from("<Q", blob, off)[0]
                if q == 0 or not ((q >> 63) & 1) or ((q >> 62) & 1):
                    continue
                key = (q >> 49) & 3
                addrdiv = (q >> 48) & 1
                div = (q >> 32) & 0xFFFF
                tgt = 0x180000000 + (q & 0xFFFFFFFF)
                owner = owner_of(text, tgt)
                if not owner:
                    continue
                stats[(key, addrdiv, div != 0)] += 1
                r = S.nearest(sorted_syms[owner], tgt)
                if not r:
                    continue
                sym, gap = r
                if A.EXEC_RE.search(sym):
                    hits.append(dict(lib=lib["name"], slot=s["va"] + off, sec=s["seg"] + "." + s["name"],
                                     key=key, addrdiv=addrdiv, div=div, tgt=tgt, owner=owner,
                                     sym=sym, gap=gap))
    with open(os.path.join(OUT, "exec_targets_any_div.txt"), "w") as f:
        f.write("auth=1 bind=0 words with target in known text, by (key, addrDiv, div!=0):\n")
        for k, v in sorted(stats.items()):
            f.write("  %s %d\n" % (k, v))
        f.write("\nEXEC-family signed pointers (ANY key/diversity): %d\n" % len(hits))
        for h in sorted(hits, key=lambda x: (x["sym"], x["slot"])):
            f.write("  slot=0x%x %-24s %-30s -> 0x%x %-22s %s key=%d addrDiv=%d div=0x%x%s\n" % (
                h["slot"], h["lib"], h["sec"], h["tgt"], h["owner"], h["sym"], h["key"],
                h["addrdiv"], h["div"], "  <== PORTABLE" if (h["key"] == 0 and h["addrdiv"] == 0 and h["div"] == 0) else ""))
    print("auth words in known text:", sum(stats.values()))
    print("EXEC-family signed pointers (any key/div):", len(hits))
    for h in hits:
        print("  %s %s key=%d ad=%d div=0x%x [slot 0x%x in %s]" % (
            h["owner"], h["sym"], h["key"], h["addrdiv"], h["div"], h["slot"], h["lib"]))


if __name__ == "__main__":
    main()
