#!/usr/bin/env python3
import re, sys
P0 = 0x1E41548F8
def enc(v):
    out=[]
    while True:
        out.append(v & 0x7f); v >>= 7
        if v == 0: break
    out.reverse()
    return bytes([x|0x80 for x in out[:-1]]+[out[-1]])
ALL = [s*0x4000 for s in range(0, 0xC000)]
def consistent(slide_cand, K, v):
    P = P0 + slide_cand
    b = P.to_bytes(8,'little')
    return b[K:K+len(v)] == v
rows=[]
for line in open(sys.argv[1]):
    m = re.match(r'slide=0x([0-9A-Fa-f]+) ([0-9a-f]+) got: (.*)', line.strip())
    if not m: continue
    s = int(m.group(1),16); b = bytes.fromhex(m.group(2))
    got = {}
    for tok in m.group(3).split():
        k, val = tok.split(':')
        got[int(k)] = None if val in ('rc','GARB') else int(val,16)
    rows.append((s, b, got))
print("rows:", len(rows))
clean_stats = {k:[0,0] for k in range(5)}
proto_ok = 0
for s, b, got in rows:
    P = P0 + s
    line=[]
    for k in range(5):
        g = got.get(k)
        if g is None:
            line.append("%d:rc"%k); continue
        v = enc(g)
        ok = (P.to_bytes(8,'little')[k:k+len(v)] == v)
        clean_stats[k][1]+=1
        if ok: clean_stats[k][0]+=1
        line.append("%d:%s" % (k, "ok" if ok else "GARB(%X)"%g))
    # protocol: iterate reads in order 1,0,2,3,4; maintain candidate set
    cands = set(ALL)
    used = []
    for k in [1,0,2,3,4]:
        g = got.get(k)
        if g is None: continue
        v = enc(g)
        nc = {c for c in cands if consistent(c, k, v)}
        if nc:
            cands = nc; used.append(k)
            if len(cands)==1: break
    okp = (len(cands)==1 and (P0 + list(cands)[0]) == P)
    proto_ok += okp
    print("slide=0x%08X %s  proto=%s used=%s cands=%d" % (s, b.hex(), "OK" if okp else "FAIL", used, len(cands)))
print("clean:", {k:"%d/%d"%(clean_stats[k][0],clean_stats[k][1]) for k in clean_stats})
print("protocol ok:", proto_ok, "/", len(rows))
