#!/usr/bin/env python3
"""scan_multi.py - jop-lab: scan libsqlite3 27.3 __text for "struct dispatchers":
indirect calls (blraaz/braaz/blraa/br) whose target is loaded from memory
([xB + off]) and where >= 1 argument register (x0..x5) is also loaded from
memory based on the same base register xB within a short backward window.
Lab-only static analysis; read-only on the dylib.

usage: LIBSQLITE=/tmp/nb-ios-sqlite/out/libsqlite3.dylib /tmp/nb-ios-venv/bin/python scan_multi.py [--min-args 1] [--json out.json]
"""
import argparse, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'agents', 'ios-sqlite', 'tools'))
os.environ.setdefault('LIBSQLITE', '/tmp/nb-ios-sqlite/out/libsqlite3.dylib')
import disasm_libsqlite as D  # noqa: E402

img = D.Image()
ts, te = img.text_va, img.text_va + img.text_size
starts = [s for s in img.starts if ts <= s < te]


def parse_ldr(mn, op):
    """return (dst, base, off) for ldr xN, [xM, #off] / ldr xN, [xM] ; else None"""
    if mn not in ('ldr', 'ldur'):
        return None
    m = re.match(r'\s*(x\d+),\s*\[(x\d+)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]\s*$', op)
    if not m:
        return None
    dst, base = m.group(1), m.group(2)
    off = int(m.group(3), 0) if m.group(3) else 0
    return dst, base, off


def parse_ldp(mn, op):
    if mn not in ('ldp',):
        return None
    m = re.match(r'\s*(x\d+),\s*(x\d+),\s*\[(x\d+)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]\s*$', op)
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3), int(m.group(4), 0) if m.group(4) else 0


def canon(r):
    r = r.strip()
    if r in ('wzr', 'xzr'):
        return 'zr'
    if r == 'lr':
        return 'x30'
    if r and r[0] == 'w' and r[1:].isdigit():
        return 'x' + r[1:]
    return r


hits = []
for si, st in enumerate(starts):
    en = starts[si + 1] if si + 1 < len(starts) else te
    if en - st > 6000:
        en = st + 6000
    try:
        insns = img.dis_stream(st, en)
    except Exception:
        continue
    # per-register definition info: (frame_idx, kind, base, off, via)
    # kind: 'ldr' (loaded from [base+off]) ; base may itself be a loaded ptr
    defs = {}
    for i, (va, mn, op) in enumerate(insns):
        l = parse_ldr(mn, op)
        if l:
            dst, base, off = l
            base_origin = defs.get(base)
            via = None
            if base_origin and base_origin[1] == 'ldr':
                via = (base_origin[2], base_origin[3])  # base = [X + off]
            defs[dst] = (i, 'ldr', base, off, via)
            continue
        lp = parse_ldp(mn, op)
        if lp:
            d1, d2, base, off = lp
            defs[d1] = (i, 'ldr', base, off, None)
            defs[d2] = (i, 'ldr', base, off + 8, None)
            continue
        if mn in ('mov',):
            m = re.match(r'\s*(x\d+),\s*(x\d+)\s*$', op)
            if m:
                defs[m.group(1)] = defs.get(m.group(2), (i, 'copy', m.group(2), 0, None))
                continue
        if mn in ('adrp', 'adr'):
            m = re.match(r'\s*(x\d+),', op)
            if m:
                defs[m.group(1)] = (i, 'addr', None, 0, None)
                continue
        if mn.startswith('bl') or mn.startswith('braa') or mn in ('br', 'blr', 'ret', 'retab'):
            # direct calls clobber x0..x18 (loosely): keep only struct-based regs
            if mn == 'bl':
                pass
            if mn in ('blraaz', 'braaz', 'blraa', 'br', 'blr'):
                # identify target register
                tm = re.match(r'\s*(x\d+)', op)
                if tm:
                    tgt = tm.group(1)
                    td = defs.get(tgt)
                    if td and td[1] == 'ldr' and i - td[0] <= 60:
                        # look for args x0..x5 loaded from same base (or via same [B+off] pointer)
                        args = []
                        for a in ('x0', 'x1', 'x2', 'x3', 'x4', 'x5'):
                            ad = defs.get(a)
                            if ad and ad[1] == 'ldr' and i - ad[0] <= 25:
                                same = (ad[2] == td[2]) or (ad[2] == td[2] and ad[3] == td[3])
                                same_via = False
                                if ad[4] and td[4] is None and False:
                                    same_via = True
                                args.append((a, ad[2], ad[3], ad[0], same))
                        if args:
                            hits.append(dict(func=st, call=va, mn=mn, tgt=tgt, tbase=td[2], toff=td[3],
                                             tage=i - td[0], args=args,
                                             same=sum(1 for a in args if a[4])))
            # after calls, invalidate defs of x0..x18 except those loaded from x19+?  (rough)
            for r in list(defs):
                if r in ('x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7', 'x8', 'x9', 'x10', 'x11',
                         'x12', 'x13', 'x14', 'x15', 'x16', 'x17', 'x18'):
                    if mn == 'bl' or mn in ('blraaz', 'braaz', 'blraa', 'blr'):
                        del defs[r]
            continue
        # other instructions that write a register: invalidate
        m = re.match(r'\s*(x\d+),', op)
        if m and mn not in ('cmp', 'cmn', 'tst', 'str', 'stur', 'stp', 'strb', 'sturh', 'sturh', 'stp'):
            if mn not in ('cbz', 'cbnz', 'tbz', 'tbnz'):
                if m.group(1) in defs and mn not in ('ldr', 'ldur', 'ldp'):
                    # heuristics: arithmetic/copy from another reg: drop
                    defs.pop(m.group(1), None)

print('total indirect-call hits with struct-loaded args:', len(hits))
print('hits with >=1 arg from same base as dispatch target:',
      sum(1 for h in hits if h['same'] >= 1))
best = [h for h in hits if h['same'] >= 2]
print('hits with >=2 args from same base:', len(best))
for h in best[:40]:
    print('FUNC %#x CALL %#x %s %s=[%s+%#x] age=%d  args: %s' % (
        h['func'], h['call'], h['mn'], h['tgt'], h['tbase'], h['toff'], h['tage'],
        ' '.join('%s=[%s+%#x]%s' % (a[0], a[1], a[2], '*' if a[4] else '') for a in h['args'])))
print('--- sample same-base>=1 ---')
for h in [x for x in hits if x['same'] >= 1][:60]:
    print('FUNC %#x CALL %#x %s %s=[%s+%#x] age=%d  args: %s' % (
        h['func'], h['call'], h['mn'], h['tgt'], h['tbase'], h['toff'], h['tage'],
        ' '.join('%s=[%s+%#x]%s' % (a[0], a[1], a[2], '*' if a[4] else '') for a in h['args'])))
ap = argparse.ArgumentParser()
ap.add_argument('--json', default=None)
a, _ = ap.parse_known_args()
if a.json:
    open(a.json, 'w').write(json.dumps(hits))
    print('wrote', a.json)
