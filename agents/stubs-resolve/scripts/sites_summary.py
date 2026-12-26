#!/usr/bin/env python3
"""Structured summary of the call sites of the sensitive stubs of libsqlite3 27.3.

For each sensitive stub (by symbol name): number of call sites, enclosing functions,
reachability from a signed target (direct signed slot or BL-closure of the scan_ext
targets, same BFS as reach.py), and path from the nearest signed target.
Writes out/sites_summary.txt.

Also prints the known 2-value-argument sites from the signed universe
(agents/jop-step2/out/scan_ext.txt) when the stub is one of them.
"""
import bisect
import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'jop-step2', 'scripts'))
from lib import Image

REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
SYMS = os.path.join(HERE, '..', 'out', 'stub_symbols_all.tsv')
WANT = re.compile(r'^_(rename|link|symlink|dlopen|dlsym|dlclose|mprotect|mmap|munmap|fork|execve|posix_spawn|kill|popen|system|open|close|write|pwrite|read|pread|unlink|rmdir|mkdir|fchmod|fchown|ftruncate|access|stat|lstat|fstat|getcwd|fopen|fclose|fread|fwrite|fseek|ftell|fprintf|fputs|fsync|fcntl|flock|fsctl|copyfile|fcopyfile|mkstemp|truncate|vm_allocate|vm_deallocate|vm_purgable_control|__mac_syscall|sandbox_check|csops|guarded_open_np|guarded_open_dprotected_np)$|^_.*sandbox.*$')
SIGNED_INTEREST = re.compile(r'rename|link|dlopen|dlsym|mprotect|exec|spawn|system|_open|_write|_pwrite|_read|pread|unlink|mmap|vm_|mac_syscall|csops|sandbox|guarded_open')


def main():
    img = Image()
    tva, tsz = img.text_va, img.text_size
    starts = [s for s in img.starts if tva <= s < tva + tsz]
    ins = list(img.dis_stream(tva, tva + tsz))
    byfunc = collections.defaultdict(list)
    for va, mn, op in ins:
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0:
            byfunc[starts[i]].append((va, mn, op))
    stub_sym = {}
    for l in open(SYMS).read().splitlines()[1:]:
        f = l.split('\t')
        stub_sym[int(f[0], 16)] = (f[2], int(f[1]), f[4])
    targets = set()
    for l in open(os.path.join(REPO, 'agents', 'jop-step2', 'out', 'scan_ext.txt')):
        m = re.match(r'T=(0x[0-9a-f]+)', l)
        if m:
            targets.add(int(m.group(1), 16))
    signed_slots = collections.defaultdict(list)
    for l in open(os.path.join(REPO, 'agents', 'universe2', 'out', 'auth_div0.tsv')).read().splitlines()[1:]:
        f = l.split('\t')
        signed_slots[int(f[3], 16)].append(int(f[0], 16))

    calls = {}
    sites = collections.defaultdict(lambda: collections.defaultdict(list))
    for f, body in byfunc.items():
        cs = set()
        for va, mn, op in body:
            if mn in ('bl', 'b'):
                m = re.match(r'#0x([0-9a-f]+)', op)
                if not m:
                    continue
                t = int(m.group(1), 16)
                if tva <= t < tva + tsz:
                    cs.add(t if t in byfunc else img.func_start(t))
                elif t in stub_sym:
                    sites[t][f].append(va)
        calls[f] = cs
    pred = {}
    seen = set()
    todo = [t for t in targets if t in byfunc]
    seen.update(todo)
    while todo:
        f = todo.pop(0)
        for c in calls.get(f, ()):
            if c not in seen:
                seen.add(c)
                pred[c] = f
                todo.append(c)

    out = []
    out.append('Stubs sensibles appelés par libsqlite3 27.3 (dsc.08, base 0x1a00c8000)')
    out.append('closure (BFS bl depuis les 137 T de scan_ext): %d / %d fonctions' % (len(seen), len(byfunc)))
    out.append('')
    for s in sorted(stub_sym):
        kind, n, sym = stub_sym[s]
        if not WANT.match(sym):
            continue
        fs = sites.get(s, {})
        out.append('## %x %s (%s, %d appels, %d fonctions)' % (s, sym, kind, n, len(fs)))
        for f, vas in sorted(fs.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            path = []
            x = f
            while x is not None and x not in targets and x in pred:
                path.append(x)
                x = pred[x]
            if x in targets:
                path.append(x)
            tags = []
            if f in signed_slots:
                tags.append('cible_signee(slots=%s)' % ','.join(hex(v) for v in signed_slots[f][:3]))
            if f in targets:
                tags.append('T_scan_ext')
            if f in seen:
                tags.append('closure')
            out.append('  %x  sites=%s  %s  chemin=%s' % (
                f, ','.join(hex(v) for v in vas),
                ' '.join(tags) if tags else 'hors_closure',
                ' <- '.join(hex(p) for p in path) if path else '-'))
        out.append('')
    txt = '\n'.join(out) + '\n'
    open(os.path.join(HERE, '..', 'out', 'sites_summary.txt'), 'w').write(txt)
    print(txt)


if __name__ == '__main__':
    main()
