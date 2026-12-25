#!/usr/bin/env python3
"""scan_signed.py - decode the chained-fixup words of arm64e dsc dylibs (extracted
by `ipsw dyld extract`) and find PAC-signed function-pointer slots that are
*portable* (key=IA(0), addrDiv=0, diversity=0) -> callable from any `blraaz`
site of the process. Reports the target of every such slot and resolves it to
a symbol, so we can see whether the copyable signed-pointer universe of other
libraries contains useful targets (system, posix_spawn, mprotect, dlopen, ...).

Encoding (dyld_chained_ptr_arm64e_auth_rebase, as found in the extracted files):
  bit 63 auth=1, bit 62 bind=0, bits 51..61 next, bits 49..50 key (0=IA,1=IB,2=DA,3=DB),
  bit 48 addrDiv, bits 32..47 diversity, bits 0..31 target (offset from cache base 0x180000000)

Usage: scan_signed.py [--dsc DIR] [--libs a b ...] [--out DIR]
"""
import collections
import glob
import os
import re
import struct
import sys

import lief

CACHE_BASE = 0x180000000

USEFUL_RE = re.compile(
    r"(exec|system|spawn|popen|fork|mprotect|mmap|vm_|dlopen|dlsym|dlclose|pthread_create|"
    r"thread_create|mach_msg|bootstrap|look_up|sandbox|csops|csr|task_for_pid|task_name|"
    r"thread_suspend|thread_get_state|setthread|mach_thread|mach_port|mach_vm|"
    r"__mac_syscall|syscall|setuid|setgid|seteuid|open|write|pwrite|rename|link\(|symlink|"
    r"fclone|copyfile|clonefile|kill|ptrace|amfi|trust|codesign|cs_|posix_|xpc_|"
    r"launch|service|bootstrap|notify_|os_log|setenv|putenv|dyld|__dyld|dladdr|"
    r"chmod|chown|unlink|mkdir|rmdir|mknod|mount|umount|chroot|pivot|swapon|reboot|"
    r"io_|IO|kext|memory_object|mach_msg|exception|sigreturn|longjmp|setjmp|exit|abort)",
    re.I,
)


def load_lib(path):
    b = lief.MachO.parse(path)
    if b is None:
        return None
    macho = b.at(0) if hasattr(b, "at") else b
    data = open(path, "rb").read()
    lib = dict(path=path, name=os.path.basename(path), macho=macho, data=data)
    secs = []
    for s in macho.sections:
        secs.append(dict(seg=s.segment_name, name=s.name, va=s.virtual_address,
                         size=s.size, off=s.offset, flags=int(s.flags) if s.flags is not None else 0))
    lib["secs"] = secs
    text = []
    for s in secs:
        if s["size"] and (s["flags"] & 0x80000000) and (s["seg"] == "__TEXT" or s["flags"] & 0x400):
            text.append((s["va"], s["va"] + s["size"]))
    if not text:
        for s in secs:
            if s["seg"] == "__TEXT" and s["name"] == "__text":
                text.append((s["va"], s["va"] + s["size"]))
    lib["text"] = text
    syms = {}
    for s in macho.symbols:
        try:
            v = int(s.value)
        except Exception:
            continue
        if v and s.name:
            syms.setdefault(v, s.name)
    for f in macho.exported_functions:
        if f.address and f.name:
            syms.setdefault(int(f.address), f.name)
    lib["syms"] = syms
    return lib


def nearest(syms_sorted, addr):
    lo, hi = 0, len(syms_sorted)
    while lo < hi:
        mid = (lo + hi) // 2
        if syms_sorted[mid][0] <= addr:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return None
    a, n = syms_sorted[lo - 1]
    return n, addr - a


def find_text_owner(text_ranges, va):
    for (a, b, name) in text_ranges:
        if a <= va < b:
            return name
    return None


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    agent = os.path.dirname(here)
    out_dir = os.path.join(agent, "out")
    dsc_dirs = ["/tmp/plainptr-scan/dsc", "/tmp/universe2/dsc"]
    libs_extra = ["/tmp/nb-ios-sqlite/out/libsqlite3.dylib"]
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--out":
            out_dir = args[i + 1]; i += 2
        elif args[i] == "--dsc":
            dsc_dirs = [args[i + 1]]; i += 2
        else:
            i += 1
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for d in dsc_dirs:
        paths += sorted(glob.glob(os.path.join(d, "*")))
    paths += [p for p in libs_extra if os.path.exists(p)]
    paths = [p for p in paths if os.path.isfile(p) and os.path.getsize(p) > 4096]
    # de-duplicate identical images (same sha256, e.g. libsystem_pthread in two dsc dirs)
    import hashlib
    seen_sha = set(); uniq = []
    for p in paths:
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        if h in seen_sha:
            print("dup skipped:", p)
            continue
        seen_sha.add(h); uniq.append(p)
    paths = uniq
    print("libs:", len(paths))
    libs = []
    for p in paths:
        try:
            lib = load_lib(p)
        except Exception as e:
            print("skip", p, e)
            continue
        if lib and lib["secs"]:
            libs.append(lib)
            print("  %-28s text=0x%x syms=%d" % (lib["name"], sum(b - a for a, b in lib["text"]), len(lib["syms"])))

    text_ranges = []
    for lib in libs:
        for (a, b) in lib["text"]:
            text_ranges.append((a, b, lib["name"]))
    # also record data ranges of known libs for classification
    data_ranges = []
    for lib in libs:
        for s in lib["secs"]:
            if s["seg"].startswith("__") and s["seg"] not in ("__TEXT", "__LINKEDIT") and s["size"]:
                data_ranges.append((s["va"], s["va"] + s["size"], lib["name"], s["seg"] + "." + s["name"]))

    sorted_syms = {}
    for lib in libs:
        sorted_syms[lib["name"]] = sorted(lib["syms"].items())

    hist = collections.Counter()
    per_lib = collections.defaultdict(collections.Counter)
    rows = []          # compatible portable slots pointing into a known text
    all_auth_text = collections.Counter()  # (key, addrdiv, div!=0) for auth_text
    other_auth = collections.Counter()
    bind_like = collections.Counter()
    unknown_targets = collections.Counter()

    for lib in libs:
        data = lib["data"]
        for s in lib["secs"]:
            if s["seg"] in ("__TEXT", "__LINKEDIT") or not s["size"] or not s["off"]:
                continue
            blob = data[s["off"]:s["off"] + s["size"]]
            n = min(len(blob), s["size"]) & ~7
            for off in range(0, n, 8):
                q = struct.unpack_from("<Q", blob, off)[0]
                if q == 0:
                    continue
                auth = (q >> 63) & 1
                bind = (q >> 62) & 1
                key = (q >> 49) & 3
                addrdiv = (q >> 48) & 1
                div = (q >> 32) & 0xFFFF
                lo = q & 0xFFFFFFFF
                slot = s["va"] + off
                if auth and not bind:
                    tgt = CACHE_BASE + lo
                    owner = find_text_owner(text_ranges, tgt)
                    if owner:
                        all_auth_text[(key, addrdiv, div != 0)] += 1
                        per_lib[lib["name"]][(key, addrdiv, div != 0)] += 1
                        if key == 0 and addrdiv == 0 and div == 0:
                            sym, gap = None, None
                            r = nearest(sorted_syms[owner], tgt)
                            if r:
                                sym, gap = r
                            rows.append(dict(slot=slot, sec=s["seg"] + "." + s["name"], lib=lib["name"],
                                             tgt=tgt, owner=owner, sym=sym or "?", gap=gap))
                    else:
                        # target not in any extracted text (could be data, stubs, or unknown dsc lib)
                        other_auth[(key, addrdiv, div != 0)] += 1
                        unknown_targets[tgt] += 1
                elif auth and bind:
                    bind_like["auth_bind"] += 1
                # non-auth words are ignored here (plain data / rebases)

    print("\n== auth=1, bind=0 words with target inside a known __text ==")
    for k, v in sorted(all_auth_text.items()):
        print("  key=%d addrDiv=%d div!=0=%s : %d" % (k[0], k[1], k[2], v))

    portable = [r for r in rows]
    print("\n== portable signed slots (key=IA, addrDiv=0, diversity=0) -> known __text: %d ==" % len(portable))
    for lib in libs:
        c = per_lib[lib["name"]]
        p = sum(1 for r in portable if r["lib"] == lib["name"])
        if sum(c.values()) or p:
            print("  %-28s auth_text=%s portable=%d" % (lib["name"], dict(c), p))

    # group by (owner, sym)
    grp = collections.Counter()
    for r in portable:
        grp[(r["owner"], r["sym"], r["gap"])] += 1

    with open(os.path.join(out_dir, "auth_div0.tsv"), "w") as f:
        f.write("slot\tlib\tsection\ttarget\towner\tsymbol\tgap\n")
        for r in sorted(portable, key=lambda x: (x["owner"], x["sym"], x["slot"])):
            f.write("0x%x\t%s\t%s\t0x%x\t%s\t%s\t%s\n" % (
                r["slot"], r["lib"], r["sec"], r["tgt"], r["owner"], r["sym"], r["gap"]))

    useful = []
    for r in portable:
        if USEFUL_RE.search(r["sym"] or ""):
            useful.append(r)

    with open(os.path.join(out_dir, "unique_targets.tsv"), "w") as f:
        f.write("owner\tsymbol\tgap\tcount\n")
        for (owner, sym, gap), cnt in sorted(grp.items()):
            f.write("%s\t%s\t%s\t%d\n" % (owner, sym, gap, cnt))

    print("\n== distinct portable targets: %d ==" % len(grp))
    # per owner summary
    owners = collections.Counter(o for (o, s, g) in grp)
    for o, c in sorted(owners.items(), key=lambda x: -x[1]):
        print("  %-28s distinct=%d" % (o, c))

    with open(os.path.join(out_dir, "useful.txt"), "w") as f:
        f.write("== portable signed slots (key=IA, addrDiv=0, div=0) whose symbol matches the useful regex ==\n")
        for r in sorted(useful, key=lambda x: (x["sym"], x["slot"])):
            f.write("0x%x %-24s %-30s -> 0x%x %s %s (+%d)\n" % (
                r["slot"], r["lib"], r["sec"], r["tgt"], r["owner"], r["sym"], r["gap"]))
    print("\n== useful-name portable slots: %d (distinct symbols: %d) ==" %
          (len(useful), len(set(r["sym"] for r in useful))))
    seen = set()
    for r in sorted(useful, key=lambda x: (x["sym"], x["slot"])):
        k = (r["owner"], r["sym"], r["gap"])
        if k in seen:
            continue
        seen.add(k)
        print("  0x%x %-22s %s (+%d)  [slot 0x%x in %s]" % (r["tgt"], r["owner"], r["sym"], r["gap"], r["slot"], r["lib"]))

    # print all distinct symbols for inspection (to a file)
    with open(os.path.join(out_dir, "all_portable_targets.txt"), "w") as f:
        for (owner, sym, gap), cnt in sorted(grp.items(), key=lambda x: (x[0][0], x[0][1], x[0][2])):
            f.write("%-26s %s (+%s) x%d\n" % (owner, sym, gap, cnt))

    # summary stats to file
    with open(os.path.join(out_dir, "summary.txt"), "w") as f:
        f.write("libs scanned: %d\n" % len(libs))
        for lib in libs:
            f.write("  %s text=0x%x syms=%d\n" % (lib["name"], sum(b - a for a, b in lib["text"]), len(lib["syms"])))
        f.write("\nauth text histogram (key, addrdiv, div!=0):\n")
        for k, v in sorted(all_auth_text.items()):
            f.write("  %s %d\n" % (k, v))
        f.write("\nauth words with target not in known text:\n")
        for k, v in sorted(other_auth.items()):
            f.write("  %s %d\n" % (k, v))
        f.write("auth_bind words: %d\n" % bind_like["auth_bind"])
        f.write("portable slots: %d, distinct targets: %d\n" % (len(portable), len(grp)))
        f.write("\nunknown targets (top 40):\n")
        for t, c in unknown_targets.most_common(40):
            f.write("  0x%x x%d\n" % (t, c))


if __name__ == "__main__":
    main()
