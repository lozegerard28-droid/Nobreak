#!/usr/bin/env python3
"""Shared helpers for jop-firstfree experiments (imports arb-write generators read-only)."""
import os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'agents', 'arb-write'))
import gen_pw, mkprog, gen_dyn_fce5  # noqa: E402

WORK = os.environ.get('WORK', '/tmp/jop-firstfree')
SIM = os.path.join(WORK, 'sim_ff')


def sym(name):
    out = subprocess.run(['nm', SIM], capture_output=True, text=True).stdout
    for l in out.splitlines():
        p = l.split()
        if len(p) == 3 and p[2] == name:
            return int(p[0], 16)
    raise SystemExit('%s not found in nm' % name)


def run_db(tag, pay, target=0x40, marker=0x1234ABCD, nrow=2, kind='write',
           env_extra=None, timeout=120):
    src = os.path.join(WORK, 'src_%s.db' % tag)
    db = os.path.join(WORK, '%s.db' % tag)
    outdb = os.path.join(WORK, 'o%s.db' % tag)
    gen_pw.build(src, pay, 42, 1016, None)
    gen_dyn_fce5.build(src, db, mode='dyn', nrow=nrow, target=target,
                       marker=marker, kind=kind)
    env = dict(os.environ, NB_JOP_ARM='1', NB_JOP_CALL='1', NB_JOP_TRACE='1',
               NB_JOP_MAX='10', NB_SETCOOKIE='1', NB_FTSTAB='1', NB_FF_TRACE='1')
    if env_extra:
        for k, v in env_extra.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)
    p = subprocess.run([SIM, 'run', db, outdb], capture_output=True, text=True,
                       env=env, timeout=timeout)
    open(os.path.join(HERE, 'logs', '%s.err' % tag), 'w').write(p.stderr)
    open(os.path.join(HERE, 'logs', '%s.out' % tag), 'w').write(p.stdout)
    return p
