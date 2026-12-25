#!/usr/bin/env python3
"""analyze_universe.py - classify the portable PAC-signed slots produced by
scan_signed.py: check each target is a real function start (LC_FUNCTION_STARTS),
group by library and symbol family, and search for exec-capable targets.

Reads out/auth_div0.tsv + dsc images (which are re-parsed for LC_FUNCTION_STARTS).
Writes out/universe_summary.txt, out/notable.tsv, out/families.txt.
"""
import collections
import glob
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
OUT = os.path.join(AGENT, "out")
DSC_DIRS = ["/tmp/plainptr-scan/dsc", "/tmp/universe2/dsc"]
EXTRA = ["/tmp/nb-ios-sqlite/out/libsqlite3.dylib"]


def load_cmds(raw):
    _, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IiiIIIII", raw, 0)
    off = 32
    out = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        out.append((cmd, off, cmdsize))
        off += cmdsize
    return out


def segname(raw, off):
    return raw[off + 8:off + 24].split(b"\0")[0].decode("latin1")


def parse_image(path):
    raw = open(path, "rb").read()
    cmds = load_cmds(raw)
    segs = {}
    for cmd, off, size in cmds:
        if cmd == 0x19:
            segs[segname(raw, off)] = struct.unpack_from("<Q", raw, off + 24)[0]
    haddr = {off: segname(raw, off) for cmd, off, _ in cmds if cmd == 0x19}
    fs = set()
    for cmd, off, size in cmds:
        if cmd == 0x26:  # LC_FUNCTION_STARTS
            dataoff, datasize = struct.unpack_from("<II", raw, off + 8)
            # base is the __TEXT vmaddr
            text_base = None
            for o, n in haddr.items():
                if n == "__TEXT":
                    text_base = struct.unpack_from("<Q", raw, o + 24)[0]
            blob = raw[dataoff:dataoff + datasize]
            i = 0
            cur = text_base
            while i < len(blob):
                b = blob[i]; i += 1
                val = b & 0x7F; shift = 7
                while b & 0x80:
                    b = blob[i]; i += 1
                    val |= (b & 0x7F) << shift; shift += 7
                if val == 0:
                    break
                cur += val
                fs.add(cur)
    return fs


EXEC_RE = re.compile(
    r"(^_+system$|^_+posix_spawn|^_+execv|^_+execve|^_+execvp|^_+execl|^_+popen$|^_+fork$|"
    r"^_+vfork$|^_+mprotect$|^_+dlopen$|^_+dlsym$|^_+dlclose$|^_+dlerror$|^_+pthread_create$|"
    r"^_+thread_create$|^_+thread_set_state$|^_+thread_get_state$|^_+thread_suspend$|"
    r"^_+thread_resume$|^_+mach_vm_|^_+vm_allocate$|^_+vm_deallocate$|^_+vm_protect$|"
    r"^_+mach_msg$|^_+mach_msg_send|^_+mach_msg_receive|^_+bootstrap_look_up|"
    r"^_+__mac_syscall$|^_+sandbox_init$|^_+sandbox_extension_|^_+csops$|^_+csr_|"
    r"^_+task_for_pid$|^_+task_name_for_pid$|^_+pid_for_task$|^_+setuid$|^_+setgid$|"
    r"^_+seteuid$|^_+setreuid$|^_+kill$|^_+ptrace$|^_+amfi_|^_+MISValidate|^_+SecStaticCode|"
    r"^_+SecCodeCheckValidity|^_+SecTrustEvaluate|^_+xpc_connection_create|"
    r"^_+xpc_connection_send|^_+launch_|^_+reboot$|^_+mount$|^_+umount$|^_+chroot$|"
    r"^_+setcontext$|^_+swapcontext$|^_+makecontext$|^_+longjmp$|^_+_longjmp$|^_+siglongjmp$|"
    r"^_+__longjmp$|^_+setjmp$|^_+sigsetjmp$|^_+__cxa_throw$|^_+__cxa_atexit$|^_+atexit$|"
    r"^_+objc_msgSend|^_+method_setImplementation$|^_+class_replaceMethod$|"
    r"^_+imp_implementationWithBlock$|^_+__imp_implementationWithBlock$|"
    r"^_+thread_create_running$|^_+syscall$|^_+__syscall$|^_+posix_spawnattr_|^_+execext|"
    r"^_+reboot3$|^_+kexec|^_+__exit$|^_+_exit$|^_+exit$)",
)

NEAR_RE = re.compile(
    r"(mach_msg|mach_port|mach_vm|mach_task|task_|thread_|vm_|pthread_|pthread_create|"
    r"xpc_|bootstrap|notify_|os_unfair|dispatch_|semaphore|signal|sigaction|"
    r"mmap|munmap|mprotect|malloc|free|realloc|calloc|memcpy|memmove|bzero|memset|"
    r"longjmp|setjmp|context|throw|terminate|unwind|syscall|sandbox|cs_|codesign|"
    r"trust|SecCode|SecStatic|MIS|amfi|launch|bank|lockdown|KeyBag|passcode|"
    r"write|read|open|close|socket|connect|send|recv|ioctl|fcntl|dup|pipe|"
    r"copyfile|clone|rename|unlink|mkdir|chmod|chown|link|stat|getcwd|"
    r"dlopen|dlsym|dl_iterate|dyld|objc_msgSend|method_|class_)",
    re.I,
)


def main():
    # symbols per owner from the scan outputs
    rows = []
    for line in open(os.path.join(OUT, "auth_div0.tsv")):
        f = line.rstrip("\n").split("\t")
        if len(f) < 7 or f[0] == "slot":
            continue
        rows.append(dict(slot=int(f[0], 16), lib=f[1], sec=f[2], tgt=int(f[3], 16),
                         owner=f[4], sym=f[5], gap=f[6]))
    # function starts per owner
    fs = {}
    for d in DSC_DIRS:
        for p in sorted(glob.glob(os.path.join(d, "*"))):
            if not os.path.isfile(p) or os.path.getsize(p) < 4096:
                continue
            name = os.path.basename(p)
            if name in fs:
                continue
            try:
                fs[name] = parse_image(p)
            except Exception as e:
                print("fs skip", name, e)
    fs["libsqlite3.dylib"] = parse_image(EXTRA[0])

    missing_fs = set(r["owner"] for r in rows if r["owner"] not in fs)
    if missing_fs:
        print("owners without function starts:", missing_fs)

    n_start = 0
    per_lib = collections.defaultdict(lambda: [0, 0, 0])  # slots, distinct, start-ok
    by_owner = collections.defaultdict(set)
    not_start = []
    for r in rows:
        ok = r["tgt"] in fs.get(r["owner"], set())
        per_lib[r["lib"]][0] += 1
        by_owner[r["owner"]].add((r["tgt"], r["sym"]))
        if ok:
            per_lib[r["lib"]][2] += 1
            n_start += 1
        else:
            not_start.append(r)
    for lib, v in per_lib.items():
        v[1] = len([1 for r in rows if r["lib"] == lib])  # placeholder (distinct computed below)
    distinct_by_owner = collections.Counter()
    for (owner), s in by_owner.items():
        distinct_by_owner[owner] = len(s)

    out = []
    out.append("portable slots (key=IA, addrDiv=0, div=0) -> known __text: %d" % len(rows))
    out.append("targets that are a LC_FUNCTION_STARTS entry: %d (%.1f%%) ; not start: %d" %
               (n_start, 100.0 * n_start / max(1, len(rows)), len(not_start)))
    out.append("")
    out.append("per source library: portable slots / distinct targets / function-start ok")
    for lib in sorted(per_lib):
        distinct = len(set((r["tgt"], r["sym"]) for r in rows if r["lib"] == lib))
        out.append("  %-30s %5d slots %5d targets %5d start-ok" % (lib, per_lib[lib][0], distinct, per_lib[lib][2]))
    out.append("")
    out.append("per target owner (library holding the code): distinct portable target functions")
    for owner, c in sorted(distinct_by_owner.items(), key=lambda x: -x[1]):
        out.append("  %-30s %5d" % (owner, c))
    out.append("")
    out.append("non-start targets (first 30):")
    for r in not_start[:30]:
        out.append("  0x%x %s %s %s (+%s)" % (r["slot"], r["lib"], r["sec"], r["sym"], r["gap"]))

    # strict exec family search over ALL rows (independent of symbol gaps)
    hits = [r for r in rows if EXEC_RE.search(r["sym"])]
    out.append("")
    out.append("EXEC-family matches among portable slots: %d" % len(hits))
    for r in hits:
        out.append("  0x%x %-24s %-30s -> 0x%x %s %s (+%s)" %
                   (r["slot"], r["lib"], r["sec"], r["tgt"], r["owner"], r["sym"], r["gap"]))

    # near-miss families: distinct symbols only
    near = collections.defaultdict(set)
    for r in rows:
        if EXEC_RE.search(r["sym"]):
            continue
        if NEAR_RE.search(r["sym"]):
            near[r["owner"]].add(r["sym"])
    out.append("")
    out.append("near-miss families (distinct symbols among portable targets, excluding exec-family):")
    for owner in sorted(near):
        syms = sorted(near[owner])
        out.append("  %s (%d): %s" % (owner, len(syms), ", ".join(syms)[:1500]))

    with open(os.path.join(OUT, "universe_summary.txt"), "w") as f:
        f.write("\n".join(out) + "\n")
    with open(os.path.join(OUT, "notable.tsv"), "w") as f:
        f.write("slot\tlib\tsection\ttarget\towner\tsymbol\tgap\n")
        for r in rows:
            if EXEC_RE.search(r["sym"]) or NEAR_RE.search(r["sym"]):
                f.write("0x%x\t%s\t%s\t0x%x\t%s\t%s\t%s\n" %
                        (r["slot"], r["lib"], r["sec"], r["tgt"], r["owner"], r["sym"], r["gap"]))
    print("\n".join(out[:4]))
    print("...")
    print("EXEC-family hits:", len(hits))
    print("written out/universe_summary.txt, out/notable.tsv")


if __name__ == "__main__":
    main()
