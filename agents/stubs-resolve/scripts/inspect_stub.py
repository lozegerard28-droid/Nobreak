#!/usr/bin/env python3
"""For a stub address: enclosing functions, BFS path from a signed target, call-site disassembly."""
import bisect, collections, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'jop-step2', 'scripts'))
from lib import Image
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))

def main():
    stub = int(sys.argv[1], 16)
    img = Image(); tva, tsz = img.text_va, img.text_size
    starts = [s for s in img.starts if tva <= s < tva + tsz]
    ins = list(img.dis_stream(tva, tva + tsz))
    byfunc = collections.defaultdict(list)
    for va, mn, op in ins:
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0: byfunc[starts[i]].append((va, mn, op))
    targets = set()
    for l in open(os.path.join(REPO, 'agents', 'jop-step2', 'out', 'scan_ext.txt')):
        m = re.match(r'T=(0x[0-9a-f]+)', l)
        if m: targets.add(int(m.group(1), 16))
    calls = {}; sites = collections.defaultdict(list)
    for f, body in byfunc.items():
        cs = set()
        for va, mn, op in body:
            if mn in ('bl', 'b'):
                m = re.match(r'#0x([0-9a-f]+)', op)
                if not m: continue
                t = int(m.group(1), 16)
                if tva <= t < tva + tsz: cs.add(t if t in byfunc else img.func_start(t))
                elif t == stub: sites[f].append((va, mn, op))
        calls[f] = cs
    # BFS with predecessors
    pred = {}; seen = set(); todo = [t for t in targets if t in byfunc]; seen.update(todo)
    while todo:
        f = todo.pop(0)
        for c in calls.get(f, ()):
            if c not in seen: seen.add(c); pred[c] = f; todo.append(c)
    tgt = targets & set(sites)
    print("signed targets calling the stub directly:", [hex(x) for x in tgt])
    for f, sl in sites.items():
        path = []
        x = f
        while x is not None and x not in targets and x in pred:
            path.append(x); x = pred[x]
        if x in targets: path.append(x)
        print("enclosing %x  in_closure=%s  path_from_target=%s" % (f, f in seen, [hex(p) for p in path]))
        for va, mn, op in sl:
            i = [k for k, (v, _, _) in enumerate(byfunc[f]) if v == va][0]
            for v2, m2, o2 in byfunc[f][max(0, i - 14):i + 4]:
                print("   %x: %-8s %s" % (v2, m2, o2))

if __name__ == '__main__':
    main()
