"""lib.py - helpers statiques pour libsqlite3 27.3 (june-batch, vague 27)."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")

def load():
    return Image(LIB)

def callees(img, st, tail=True):
    """{target: [va...]} : bl + branches de queue hors fonction."""
    out = {}
    lo, hi = st, img.func_end(st)
    for va, mn, op in img.dis_stream(lo, hi):
        if not op.startswith("#"):
            continue
        t = int(op[1:], 16)
        if mn == "bl":
            out.setdefault(t, []).append(va)
        elif tail and mn.startswith("b") and mn not in ("bl", "blr", "blraaz", "br") and not (lo <= t < hi):
            out.setdefault(t, []).append(va)
    return out

def internal(img, tg):
    return {t: v for t, v in tg.items() if img.text_va <= t < img.text_va + img.text_size and t not in img.exports}

def disp(img, st, lo=None, hi=None):
    for va, mn, op in img.dis_func(st):
        if lo is not None and not (lo <= va <= hi):
            continue
        print("  %#x: %-8s %s" % (va, mn, op))
