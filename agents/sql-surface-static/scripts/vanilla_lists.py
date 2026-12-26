#!/usr/bin/env python3
"""Extract builtin SQL function names and pragma names from the vanilla 3.54.0 amalgamation."""
import re, sys, json
SRC = '/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c'

def vanilla_functions(src=SRC):
    lines = open(src, encoding='latin1').read().split('\n')
    a = next(i for i, l in enumerate(lines) if 'static FuncDef aBuiltinFunc[] = {' in l)
    # end: next "};" at col 0
    b = next(i for i in range(a + 1, len(lines)) if lines[i].startswith('};'))
    names = set()
    rx = re.compile(r'\b(?:FUNCTION2?|VFUNCTION|SFUNCTION|MFUNCTION|JFUNCTION|INLINE_FUNC|TEST_FUNC|DFUNCTION|PURE_DATE|STR_FUNCTION|LIKEFUNC|TRIM_FUNC|WINDOWFUNC|GEOPOLY_FUNC|FTS5_FUNC)\(\s*(\w+)')
    for l in lines[a:b]:
        m = rx.search(l)
        if m:
            names.add(m.group(1))
    # names passed to sqlite3CreateFunc / aFts5... in FTS/RTREE registration strings
    for extra in ['fts5', 'fts5_source_id', 'fts5_get_locale']:
        names.add(extra)
    return sorted(names)

def vanilla_pragmas(src=SRC):
    lines = open(src, encoding='latin1').read().split('\n')
    a = next(i for i, l in enumerate(lines) if 'static const PragmaName aPragmaName[] = {' in l)
    b = next(i for i in range(a + 1, len(lines)) if lines[i].startswith('};'))
    names = []
    for l in lines[a:b]:
        m = re.search(r'zName:\s*\*/\s*"(\w+)"', l)
        if m:
            names.append(m.group(1))
    return sorted(set(names))

def vanilla_compile_options(src=SRC):
    lines = open(src, encoding='latin1').read().split('\n')
    a = next(i for i, l in enumerate(lines) if 'azCompileOpt[] = {' in l)
    b = next(i for i in range(a + 1, len(lines)) if lines[i].startswith('};'))
    names = []
    for l in lines[a:b]:
        m = re.match(r'\s*"([A-Z0-9_=.,-]+)"', l)
        if m:
            names.append(m.group(1))
    return sorted(set(names))

if __name__ == '__main__':
    print(len(vanilla_functions()), 'functions')
    print(len(vanilla_pragmas()), 'pragmas')
    print(len(vanilla_compile_options()), 'compile options')
