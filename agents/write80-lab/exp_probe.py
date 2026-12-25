#!/usr/bin/env python3
"""exp_probe.py - quick lab checks (Nobreak/agents/write80-lab):
  a) P2 = 0x80000000+k (same write, 0x80 continuation byte before p3)
  b) dynamic mount: relation ft - aData across runs
  c) dynamic mount: resume pc / Goto(0) trampoline
All lab only (Linux x86_64, SQLite 3.54.0 base, simulated XZone, -no-pie).
"""
import os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
AW = os.path.join(REPO, "agents/arb-write")
sys.path.insert(0, AW)
import gen_pw, mkprog, gen_dyn_fce5

WORK = os.environ.get("WORK", "/tmp/write80-lab")
SIM = os.path.join(WORK, "sim_arb")
CAN = 0x40000000


def bswap32(v):
    return int.from_bytes((v & 0xffffffff).to_bytes(4, 'big'), 'little')


def run_sim(db, outdb, env_extra=None, timeout=90):
    env = dict(os.environ, XZ_PIVOT_LOW='%x' % CAN)
    if env_extra:
        env.update(env_extra)
    return subprocess.run([SIM, 'run', db, outdb], capture_output=True, text=True, env=env, timeout=timeout)


def test_hi():
    LO, HI = 0x55667788, 0x11223344
    ops = [
        mkprog.op('SetCookie', p1=2, p2=301, p3=bswap32(CAN - 36)),
        mkprog.op('SetCookie', p1=2, p2=0x80000001, p3=bswap32(HI)),
        mkprog.op('SetCookie', p1=2, p2=0, p3=bswap32(LO)),
        mkprog.op('Halt'),
    ]
    pay = mkprog.make_payload(ops)
    ok, est, out = mkprog.check_framing(pay)
    print('P2hi framing ok=%s est=%d outlen=%d' % (ok, est, len(out)))
    db = os.path.join(WORK, 'hi.db'); outdb = os.path.join(WORK, 'ohi.db')
    gen_pw.build(db, pay, 42, 1016, None)
    p = run_sim(db, outdb, {'NB_SETCOOKIE': '1'})
    for l in p.stderr.splitlines():
        if 'idx=21474836' in l or 'XZ_PIVOT' in l or 'NBSEGV' in l:
            print(' ', l[:170])
    print('  stdout:', p.stdout.strip()[:120])


def test_rel():
    """dynamic mount: ft (i=0) vs aData relation over runs."""
    src = os.path.join(WORK, 'src_rel.db'); db = os.path.join(WORK, 'rel.db')
    gen_pw.build(src, gen_dyn_fce5.placeholder_payload(301, 'write8'), 42, 1016, None)
    gen_dyn_fce5.build(src, db, mode='dyn', nrow=2, target=0x40, marker=0x1234ABCD, kind='write8')
    for i in range(3):
        p = run_sim(db, os.path.join(WORK, 'orel.db'), {'NB_SETCOOKIE': '1', 'NB_FTSTAB': '1'})
        ft = None; ad = None
        for l in p.stderr.splitlines():
            m = re.search(r'NBFTSTAB_INIT=(0x[0-9a-f]+)', l)
            if m and ft is None: ft = int(m.group(1), 16)
            m = re.search(r'NBSETCOOKIE iDb=2 idx=301 .* aData=(0x[0-9a-f]+)', l)
            if m: ad = int(m.group(1), 16)
            if 'XZ_PIVOT' in l: pass
        print('run%d: ft=%s aData=%s diff=%s' % (i, hex(ft) if ft else None, hex(ad) if ad else None,
                                                    hex(ft - ad) if (ft and ad) else None))


if __name__ == '__main__':
    which = sys.argv[1] if len(sys.argv) > 1 else 'all'
    if which in ('all', 'hi'): test_hi()
    if which in ('all', 'rel'): test_rel()
