#!/usr/bin/env python3
"""Reachability from the signed-universe targets (the 521 internal targets used by jop-step2)
through direct bl calls inside libsqlite3, and the stub-island symbols called in that closure."""
import bisect, collections, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'jop-step2', 'scripts'))
from lib import Image

REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
SYMS = os.path.join(HERE, '..', 'out', 'stub_symbols_all.tsv')

def main():
    img = Image()
    tva, tsz = img.text_va, img.text_size
    starts = [s for s in img.starts if tva <= s < tva + tsz]
    print("function starts:", len(starts))
    stub_sym = {}
    for l in open(SYMS).read().splitlines()[1:]:
        f = l.split('\t')
        stub_sym[int(f[0], 16)] = f[4]
    # targets of the signed universe as used by jop-step2 scan_ext
    targets = set()
    for l in open(os.path.join(REPO, 'agents', 'jop-step2', 'out', 'scan_ext.txt')):
        m = re.match(r'T=(0x[0-9a-f]+)', l)
        if m: targets.add(int(m.group(1), 16))
    print("signed targets (scan_ext T):", len(targets))
    # disassemble once, split by function
    ins = list(img.dis_stream(tva, tva + tsz))
    byfunc = collections.defaultdict(list)
    for va, mn, op in ins:
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0: byfunc[starts[i]].append((va, mn, op))
    calls = {}
    stubs_of = {}
    for f, body in byfunc.items():
        cs = set(); st = collections.Counter()
        for va, mn, op in body:
            if mn in ('bl', 'b'):
                m = re.match(r'#0x([0-9a-f]+)', op)
                if not m: continue
                t = int(m.group(1), 16)
                if tva <= t < tva + tsz: cs.add(t if t in byfunc else img.func_start(t))
                elif t in stub_sym: st[t] += 1
        calls[f] = cs; stubs_of[f] = st
    # BFS
    seen = set(); todo = [t for t in targets if t in byfunc]
    seen.update(todo)
    while todo:
        f = todo.pop()
        for c in calls.get(f, ()):
            if c not in seen:
                seen.add(c); todo.append(c)
    print("closure size:", len(seen), "of", len(byfunc), "functions with code")
    agg = collections.Counter()
    for f in seen:
        for s, n in stubs_of.get(f, {}).items(): agg[s] += n
    print("== stub symbols called in the closure (stub n_calls symbol)")
    for s, n in sorted(agg.items(), key=lambda kv: (-kv[1], kv[0])):
        print("%x\t%d\t%s" % (s, n, stub_sym[s]))
    # interesting symbols
    want = re.compile(r'rename|link|dlopen|dlsym|mprotect|syscall|sandbox|csops|fork|exec|spawn|kill|popen|system|_open|_write|_pwrite|_read|pread|_close|unlink|mmap|vm_')
    print("== interesting (all sites, with enclosing function):")
    for s, sym in sorted(stub_sym.items()):
        if want.search(sym):
            funcs = [f for f in byfunc if s in stubs_of.get(f, {})]
            print("%x %s calls=%d enclosing=%d in_closure=%d in_targets=%d" % (
                s, sym, sum(stubs_of[f][s] for f in funcs), len(funcs),
                sum(1 for f in funcs if f in seen), sum(1 for f in funcs if f in targets)))
if __name__ == '__main__':
    main()
