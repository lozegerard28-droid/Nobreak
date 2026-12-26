#!/usr/bin/env python3
"""Extract the SQLite compile options compiled into libsqlite3.dylib (strings of the
azCompileOpt[] block in __cstring: file offsets 0x1b4ff0..0x1b5720) and compare with the
vanilla 3.54.0 azCompileOpt list."""
import re, sys, os
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vanilla_lists as V

RAW = '/tmp/sql-surface-static/strings_raw.txt'
def bin_opts():
    out = []
    for l in open(RAW):
        o, s = l.rstrip('\n').split('\t', 1)
        o = int(o, 16)
        if 0x1b4ff0 <= o <= 0x1b5720 and re.fullmatch(r'[A-Z][A-Z0-9_]+(=[!-~]+)?', s) and s not in ('SQLITE_AUTO_TRACE', 'SQLITE_AUTO_PROFILE'):
            out.append((o, s))
    return sorted(out)

if __name__ == '__main__':
    b = bin_opts(); names = set(s for o, s in b)
    v = set(V.vanilla_compile_options())
    print('binary compile options (azCompileOpt): %d' % len(b))
    for o, s in b: print('  %#x %s' % (0x19e790000 + o, s))
    print('not in vanilla azCompileOpt list:', sorted(n for n in names if n not in v))
