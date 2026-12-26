#!/usr/bin/env python3
"""Shared helpers for xlog-lab experiments (imports arb-write generators read-only)."""
import os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'agents', 'arb-write'))
import gen_pw, mkprog, gen_dyn_fce5  # noqa: E402

WORK = os.environ.get('WORK', '/tmp/temp-hijack-lab')
SIM = os.path.join(WORK, 'sim_temp')
PRELOAD_TRACE = os.path.join(WORK, 'preload_trace.so')
PRELOAD_BLOCK = os.path.join(WORK, 'preload_block_unlink.so')
TMPD = os.path.join(WORK, 'tmp')
SYS_TMP = os.path.join(WORK, 'sys_tmp')
RDIR = os.path.join(WORK, 'rdir')


def sym(name):
    out = subprocess.run(['nm', SIM], capture_output=True, text=True).stdout
    for l in out.splitlines():
        p = l.split()
        if len(p) == 3 and p[2] == name:
            return int(p[0], 16)
    raise SystemExit('%s not found in nm' % name)


def probe():
    """Run `sim_sqllog probe` and return the real addresses printed by the binary."""
    p = subprocess.run([SIM, 'probe'], capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    d = {}
    for tok in p.stdout.split():
        if '=' in tok:
            k, v = tok.split('=', 1)
            d[k] = int(v, 16)
    return d
