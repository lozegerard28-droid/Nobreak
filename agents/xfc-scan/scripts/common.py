#!/usr/bin/env python3
"""Helpers for the xfc-scan analysis (libsqlite3.dylib iOS 27.3, sha256 9e269802...)."""
import os, sys, struct, bisect
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'jop-step2', 'scripts'))
from lib import Image
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
STUBS = os.path.join(REPO, 'agents', 'stubs-resolve', 'out', 'stub_symbols_all.tsv')
XFC = 0x19e7f6b4c
SWITCH_BASE = 0x19e7f8f38
SWITCH_PC = 0x19e7f6bd4

def load_stub_names():
    m = {}
    try:
        for l in open(STUBS).read().splitlines()[1:]:
            f = l.split('\t')
            if len(f) >= 5:
                m[int(f[0], 16)] = f[4]
    except FileNotFoundError:
        pass
    return m

def cstr(img, va, maxn=200):
    b = img.read(va, maxn)
    if not b:
        return None
    e = b.find(b'\0')
    if e < 0:
        e = len(b)
    s = b[:e]
    try:
        t = s.decode('utf-8')
    except UnicodeDecodeError:
        return None
    if len(t) >= 2 and all(32 <= ord(c) < 127 for c in t):
        return t
    return None

def signed_word_target(w):
    """Decode a dyld chained arm64e auth rebase word -> (target, auth, key, div) or None."""
    if w == 0:
        return None
    auth = (w >> 63) & 1
    bind = (w >> 62) & 1
    if not auth or bind:
        return None
    key = (w >> 49) & 3
    div = (w >> 32) & 0xffff
    t = w & 0xffffffff
    if t == 0:
        return None
    return (0x180000000 + t, auth, key, div)
