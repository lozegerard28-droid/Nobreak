#!/usr/bin/env python3
"""Shared helpers for chain2-lab experiments (imports arb-write generators read-only)."""
import os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'agents', 'arb-write'))
import gen_pw, mkprog, gen_dyn_fce5  # noqa: E402

WORK = os.environ.get('WORK', '/tmp/chain2-lab')
SIM = os.path.join(WORK, 'sim_chain2')


def probe():
    """Run `sim_chain2 probe` and return the real addresses printed by the binary."""
    p = subprocess.run([SIM, 'probe'], capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    d = {}
    for tok in p.stdout.split():
        if '=' in tok:
            k, v = tok.split('=', 1)
            d[k] = int(v, 16)
    return d
