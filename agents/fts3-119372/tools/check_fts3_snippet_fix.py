#!/usr/bin/env python3
"""check_fts3_snippet_fix.py - is the CVE-2026-119372 fix (a87bd24, 2026-08-17) in
the iOS 27.3 libsqlite3.dylib (sha256 9e269802..., source-id 2026-04-09 8fa8248e...aapl)?

Fix (trunk e4635c4153 / a87bd24): fts3BestSnippet() calls
    sqlite3Fts3ExprIterate(pExpr, fts3SnippetFindPositions, &sIter)
TWICE in a row (second call only if rc==SQLITE_OK).
Before the fix: one call.

No symbols in the Apple dylib, so the functions are found by the FTS3 snippet()
error string and by the inlined call structure:
  - "wrong number of arguments to function snippet()" is referenced by
    fts3SnippetFunc (FTS3, also refs "fts3cursor" / "<b>...</b>") and by
    fts5SnippetFunction (FTS5, 0x19e90f050).
  - in Apple's build sqlite3Fts3Snippet + fts3BestSnippet are inlined into
    fts3SnippetFunc (0x19e8dd500..0x19e8ded70).
  - fts3ExprIterate2 (0x19e8e0c08) is called with a PAC-signed callback:
      0x19e8e0be4 = fts3ExprLoadDoclistsCb   (also from fts3ExprLoadDoclists)
      0x19e8e0adc = fts3SnippetFindPositions (the one that caches pHead/pTail)
Run: LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python check_fts3_snippet_fix.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

IT_CB = 0x19E8E0BE4      # fts3ExprLoadDoclistsCb
FP_CB = 0x19E8E0ADC      # fts3SnippetFindPositions
ITER2 = 0x19E8E0C08      # fts3ExprIterate2


def main():
    img = Image(os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib"))
    print("dylib:", img.path)
    for va, s in img.find_strings("2026-04-09"):
        print("  source-id string %r at %#x" % (s[:60], va))

    # compile-option strings (sqlite3_compileoption_used): FTS3/FTS4/parenthesis syntax compiled in
    for opt in ("ENABLE_FTS3", "ENABLE_FTS3_PARENTHESIS", "ENABLE_FTS4",
                "ENABLE_FTS3_TOKENIZER", "ENABLE_FTS5"):
        hits = img.find_strings(opt)
        print("  compile option %-24s present: %s" % (opt, "yes @ %#x" % hits[0][0] if hits else "NO"))
        assert hits, opt

    msg = [va for va, s in img.find_strings("wrong number of arguments to function snippet()")]
    assert len(msg) == 1, msg
    print("string 'wrong number of arguments to function snippet()' at %#x" % msg[0])
    refs = img.xrefs(msg[0])
    print("  referenced by functions:", ", ".join("%#x" % st for st, _, _ in refs))
    assert len(refs) == 2, refs

    # pick the FTS3 function: the one that also references "fts3cursor"
    cur = [va for va, s in img.find_strings("fts3cursor")]
    assert len(cur) == 1
    fts3 = None
    for st, _, _ in refs:
        txt = ["%s %s" % (mn, op) for _, mn, op in img.dis_func(st)]
        if any("0x%x" % (cur[0] & 0xFFF) in t for t in txt):
            fts3 = st
            break
    assert fts3 is not None
    print("FTS3 fts3SnippetFunc (with inlined sqlite3Fts3Snippet/fts3BestSnippet): %#x..%#x"
          % (fts3, img.func_end(fts3)))
    insns = img.dis_func(fts3)
    print("  %d instructions" % len(insns))

    # all calls to fts3ExprIterate2 and the callback in x2 (paciza x16 just before)
    calls = []
    for i, (va, mn, op) in enumerate(insns):
        if mn == "bl" and op == "#%#x" % ITER2:
            cb = None
            for j in range(i - 1, max(-1, i - 12), -1):
                pv, pmn, pop = insns[j]
                m = re.match(r"x16, x16, #(0x[0-9a-f]+)$", pop)
                if pmn == "add" and m:
                    page = [int(op2.split("#")[1], 16) for _, mn2, op2 in insns[max(0, j - 3):j]
                            if mn2 == "adrp" and op2.startswith("x16,")]
                    if page:
                        cb = page[-1] + int(m.group(1), 16)
                    break
            calls.append((va, cb))
            print("  call fts3ExprIterate2 at %#x, callback=%s" % (va, ("%#x" % cb) if cb else "?"))

    n_it = sum(1 for _, cb in calls if cb == IT_CB)
    n_fp = sum(1 for _, cb in calls if cb == FP_CB)
    other = [(v, c) for v, c in calls if c not in (IT_CB, FP_CB)]
    print("  calls with fts3ExprLoadDoclistsCb : %d" % n_it)
    print("  calls with fts3SnippetFindPositions: %d" % n_fp)
    if other:
        print("  other callbacks:", other)

    if n_fp <= 1:
        print("VERDICT: fix a87bd24 ABSENT (fts3BestSnippet calls fts3SnippetFindPositions %d time;"
              " fixed code calls it twice) -> CVE-2026-119372 applies to 27.3" % n_fp)
    else:
        print("VERDICT: fix PRESENT (%d calls to fts3SnippetFindPositions)" % n_fp)


if __name__ == "__main__":
    main()
