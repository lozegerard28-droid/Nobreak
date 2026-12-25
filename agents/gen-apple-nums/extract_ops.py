#!/usr/bin/env python3
"""extract_ops.py - decode the Apple 27.3 opcode tables from the real binary and
write the bundled TSVs used by vdbeop.py:

  out/apple_ops.tsv        idx \t name \t vanilla_idx (or empty)
  out/vanilla_ops.tsv      idx \t name
  out/apple_handlers.tsv   idx \t name \t VdbeExec handler VA (hex, empty if no switch entry)
  out/ops_diff.txt         summary of the differences Apple vs vanilla 3.54.0

Run with the venv that has lief + capstone:
  /tmp/nb-ios-venv/bin/python extract_ops.py

Sources:
  - Apple dylib : $LIBSQLITE or /tmp/nb-ios-sqlite/out/libsqlite3.dylib
                  (iOS 27.3 24C69, sha256 9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e)
  - vanilla src : $AMAL or /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c
                  (SQLite 3.54.0 amalgamation; the lab builds)

Method (CPU-only, static):
  - sqlite3OpcodeName(int) is an array `azName[]` of 8-byte words at
    AZNAME_TABLE = 0x1e0d43d78 (base image 0x19e790000); the low 32 bits of each
    word are (cstring VA - 0x180000000).  Apple: 192 entries.
  - VdbeExec's opcode switch: `cmp x16,#0xba` (187 entries, 0..186) and a table
    of int32 offsets at SW_TABLE = 0x19e7c9de4 relative to SW_PC = 0x19e7bf2a8.
"""
import hashlib
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
import disasm_libsqlite as D  # noqa: E402

DYLIB = os.environ.get("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
AMAL = os.environ.get("AMAL", "/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c")
EXPECTED_SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"

AZNAME_TABLE = 0x1e0d43d78
SW_PC = 0x19e7bf2a8
SW_TABLE = 0x19e7c9de4
SW_MAX = 0xba                  # entries 0..186

# Expected handlers (checked by blueprint-root/scripts/verify_apple.py; we
# re-derive them from the switch table instead of trusting these constants).
EXPECT_HANDLERS = {
    "Goto": 0x19e7c5adc,
    "Halt": 0x19e7c2200,
    "SetCookie": 0x19e7c0a0c,
}


def cstr(data, off):
    e = data.find(b"\0", off)
    return data[off:e].decode("latin1")


def decode_apple_ops(img):
    out = {}
    for i in range(192):
        b = img.read(AZNAME_TABLE + 8 * i, 8)
        w = struct.unpack("<Q", b)[0]
        va = 0x180000000 + (w & 0xFFFFFFFF)
        off = img.va_to_off(va)
        if off is None:
            raise SystemExit("azName[%d]: VA 0x%x not in any section" % (i, va))
        out[i] = cstr(img.data, off)
    return out


def decode_apple_handlers(img):
    data = img.read(SW_TABLE, (SW_MAX + 1) * 4)
    h = {}
    for op in range(SW_MAX + 1):
        rel = struct.unpack_from("<i", data, op * 4)[0]
        h[op] = SW_PC + rel
    return h


def parse_vanilla_ops(path):
    txt = open(path, "r", errors="replace").read()
    m = re.search(r"SQLITE_PRIVATE const char \*sqlite3OpcodeName\(int i\)\{(.*?)\n\}", txt, re.S)
    if not m:
        raise SystemExit("sqlite3OpcodeName not found in %s" % path)
    out = {}
    for mo in re.finditer(r"/\*\s*(\d+)\s*\*/\s*\"([A-Za-z0-9]+)\"", m.group(1)):
        out[int(mo.group(1))] = mo.group(2)
    if not out:
        raise SystemExit("empty vanilla table")
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    sha = hashlib.sha256(open(DYLIB, "rb").read()).hexdigest()
    print("dylib : %s" % DYLIB)
    print("sha256: %s%s" % (sha, "  (matches 27.3)" if sha == EXPECTED_SHA else "  (UNEXPECTED)"))
    if sha != EXPECTED_SHA:
        raise SystemExit("unexpected dylib sha256")
    img = D.Image(DYLIB)
    aops = decode_apple_ops(img)
    ahand = decode_apple_handlers(img)
    vops = parse_vanilla_ops(AMAL)
    print("apple  : %d opcodes (0..%d)" % (len(aops), max(aops)))
    print("vanilla: %d opcodes (0..%d)  [%s]" % (len(vops), max(vops), AMAL))

    vname_to_idx = {n: i for i, n in aops.items()}
    vanilla_by_name = {n: i for i, n in vops.items()}
    a_by_name = {n: i for i, n in aops.items()}

    # --- write TSVs ---
    with open(os.path.join(OUT, "apple_ops.tsv"), "w") as f:
        f.write("# idx\tname\tvanilla_idx\tvanilla_name\n")
        for i in sorted(aops):
            n = aops[i]
            vi = vanilla_by_name.get(n)
            f.write("%d\t%s\t%s\t%s\n" % (i, n, "" if vi is None else vi,
                                          "" if vi is None else vops[vi]))
    with open(os.path.join(OUT, "vanilla_ops.tsv"), "w") as f:
        f.write("# idx\tname\n")
        for i in sorted(vops):
            f.write("%d\t%s\n" % (i, vops[i]))
    with open(os.path.join(OUT, "apple_handlers.tsv"), "w") as f:
        f.write("# idx\tname\thandler_va\tdelta_vs_pc\n")
        for i in sorted(aops):
            h = ahand.get(i)
            f.write("%d\t%s\t%s\t%s\n" % (i, aops[i], "" if h is None else "%#x" % h,
                                          "" if h is None else "%+d" % (h - SW_PC)))

    # --- diff summary ---
    lines = []
    lines.append("Apple 27.3 vs vanilla SQLite 3.54.0 VDBE opcode numbering")
    lines.append("apple: %d entries; vanilla: %d entries" % (len(aops), len(vops)))
    apple_only = [n for n in aops.values() if n not in vanilla_by_name]
    vanilla_only = [n for n in vops.values() if n not in a_by_name]
    lines.append("Apple-only names: %s" % (apple_only or "-"))
    lines.append("Vanilla-only names: %s" % (vanilla_only or "-"))
    first = None
    for i in range(min(len(aops), len(vops))):
        if aops[i] != vops[i]:
            first = i
            break
    lines.append("first divergent index: %s (vanilla %r vs Apple %r)"
                 % (first, vops.get(first), aops.get(first)))
    moved = [(n, vanilla_by_name[n], a_by_name[n]) for n in aops.values()
             if n in vanilla_by_name and vanilla_by_name[n] != a_by_name[n]]
    lines.append("names with a different index: %d" % len(moved))
    lines.append("")
    lines.append("%-10s %6s %8s %6s" % ("name", "Apple", "vanilla", "delta"))
    key_names = ["Goto", "Once", "HaltIfNull", "Halt", "Integer", "Null", "Blob", "Variable",
                 "Move", "Copy", "ResultRow", "SetCookie", "Concat", "OpenRead", "OpenWrite",
                 "String8", "SqlExec", "Noop", "IfNotOpen", "SoftNull", "Function", "PureFunc"]
    for n in key_names:
        a = a_by_name.get(n)
        v = vanilla_by_name.get(n)
        d = "%+d" % (a - v) if (a is not None and v is not None) else "-"
        lines.append("%-10s %6s %8s %6s" % (n, a, v, d))
    lines.append("")
    lines.append("all moved names (name, vanilla, apple):")
    for n, v, a in sorted(moved, key=lambda x: x[2]):
        lines.append("  %-12s %3d -> %3d (%+d)" % (n, v, a, a - v))
    with open(os.path.join(OUT, "ops_diff.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")

    # --- handler cross-check ---
    print()
    print("%-10s %5s %5s %+5s %12s" % ("name", "apple", "vanil", "delta", "handler"))
    for n in ["Goto", "Once", "Halt", "Integer", "Null", "Blob", "Move", "ResultRow",
              "SetCookie", "Concat", "OpenRead", "String8", "SqlExec"]:
        a = a_by_name[n]
        v = vanilla_by_name.get(n)
        h = ahand.get(a)
        print("%-10s %5d %5s %+5s %12s" % (n, a, v, (a - v) if v is not None else "-",
                                          "0x%x" % h if h else "-"))
    hok = True
    for n, want in EXPECT_HANDLERS.items():
        got = ahand.get(a_by_name[n])
        if got != want:
            hok = False
            print("HANDLER MISMATCH %s: got %s want 0x%x" % (n, got, want))
    print("handler cross-check (Goto/Halt/SetCookie): %s" % ("OK" if hok else "FAILED"))
    print("switch entries: 0..%d (%d)" % (SW_MAX, SW_MAX + 1))
    print("wrote out/apple_ops.tsv (%d), out/vanilla_ops.tsv (%d), out/apple_handlers.tsv, out/ops_diff.txt"
          % (len(aops), len(vops)))
    return 0 if hok else 1


if __name__ == "__main__":
    sys.exit(main())
