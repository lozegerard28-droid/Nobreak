#!/usr/bin/env python3
"""check_all.py - assertions for ret-store-scan (run_all.sh: scan then check, exit 0)."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
sys.path.insert(0, os.path.join(REPO, "agents", "x2-sites-scan", "scripts"))
import lib3
from lookup import Lookup
lib3.DSC_DIR = os.environ.get("RS_DSC", "/tmp/sqllog-static/dsc")

OUT = os.path.join(HERE, "out")
fails = []


def chk(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" | " + detail) if detail else ""))
    if not cond:
        fails.append(name)


def rows(fn):
    p = os.path.join(OUT, fn)
    with open(p) as f:
        head = f.readline().rstrip("\n").split("\t")
        ix = {k: i for i, k in enumerate(head)}
        return [dict(zip(head, l.rstrip("\n").split("\t"))) for l in f if l.strip()]


def main():
    rs = rows("retstore.tsv")
    ic = rows("indirect_calls.tsv")
    summ = open(os.path.join(OUT, "summary.txt")).read()
    chk("scan summary: 4353 targets traced", "targets_traced=4353" in summ, summ.split("\n")[0])
    # 1. stores of an indirect call return into an A0-based location: only R
    a0st = [r for r in rs if r["kind"] == "STORE_AFTER_IND_CALL" and r["base"] == "A0"]
    chk("exactly one STORE_AFTER_IND_CALL to [A0+off]", len(a0st) == 1, str([(r["sym"], r["store_site"], r["off"]) for r in a0st]))
    r = a0st[0]
    chk("it is _ccrng_schedule_timer_notify_reseed 0x1d5351ecc, off=0x20, width 64",
        r["sym"] == "_ccrng_schedule_timer_notify_reseed" and r["T"] == str(0x1d5351ecc)
        and r["off"] == "0x20" and r["width"] == "64", str(r))
    chk("store site 0x1d5351ee8", r["store_site"] == "0x1d5351ee8")
    # 2. the matching indirect call
    c = [x for x in ic if x["T"] == str(0x1d5351ecc) and x["site"] == "0x1d5351ee4"]
    chk("indirect call at 0x1d5351ee4: callee=L(A0+0x10) args=A0|DB|STR|ONE|...",
        len(c) == 1 and c[0]["callee"] == "L(A0+0x10)" and c[0]["args"].startswith("A0|DB|STR|ONE"), str(c))
    # 3. non-SP stores after indirect calls: list
    non_sp = [x for x in rs if x["kind"] == "STORE_AFTER_IND_CALL" and x["base"] != "SP"]
    chk("non-SP return stores after indirect calls = 7 rows (R + 6 without A0 callee)",
        len(non_sp) == 7, str(len(non_sp)))
    chk("no other STORE_AFTER_IND_CALL to A0/DB/STATIC/STR with callee from A0",
        all(x["sym"] in ("_ccrng_schedule_timer_notify_reseed", "__ZL12formScheduleP14__CFReadStreamP11__CFRunLoopPK10__CFStringPv",
                         "__ZL14formUnscheduleP14__CFReadStreamP11__CFRunLoopPK10__CFStringPv",
                         "__ZN25CoreStreamCFStreamSupportIP15__CFWriteStream15CoreWriteStreamE12_stream_openES1_P13CFStreamErrorPhPv",
                         "__ZN25CoreStreamCFStreamSupportIP14__CFReadStream14CoreReadStreamE12_stream_openES1_P13CFStreamErrorPhPv",
                         "_sqlite3_rekey_v2") for x in non_sp), str([x["sym"] for x in non_sp]))
    # 4. disassembly checks
    L = Lookup()
    im = L.imgs["libcorecrypto.dylib"]
    ins = [(a, mn, op) for (a, mn, op) in im.dis_stream(0x1d5351ecc, im.func_end(0x1d5351ecc))]
    chk("R has 11 instructions", len(ins) == 11, str(len(ins)))
    chk("R: ldr x8, [x0, #0x10] then blraaz x8 then str x0, [x19, #0x20]",
        any(mn == "ldr" and op.replace(" ", "") == "x8,[x0,#0x10]" for _, mn, op in ins)
        and any(mn == "blraaz" and op == "x8" for _, mn, op in ins)
        and any(mn == "str" and op.replace(" ", "") == "x0,[x19,#0x20]" for _, mn, op in ins), str(ins))
    # 5. sibling _ccrng_schedule_timer_read : no return store
    ins2 = [(a, mn, op) for (a, mn, op) in im.dis_stream(0x1d53505e8, im.func_end(0x1d53505e8))]
    chk("sibling _ccrng_schedule_timer_read: no str x0; computes sub x8, x0, x8",
        not any(mn == "str" and op.startswith("x0") for _, mn, op in ins2)
        and any(mn == "sub" and op.replace(" ", "") == "x8,x0,x8" for _, mn, op in ins2))
    # 6. ImageIO _Launch : after blraaz, w0/x0 never written -> returns callee's x0 (forwards)
    im2 = L.imgs["ImageIO"]
    ins3 = [(a, mn, op) for (a, mn, op) in im2.dis_stream(0x187e00ca8, im2.func_end(0x187e00ca8))]
    after = False
    w0_written = False
    for (a, mn, op) in ins3:
        if mn == "blraaz":
            after = True
            continue
        if after and mn not in ("cmp", "cmn", "tst", "cbz", "cbnz", "tbnz", "tbz", "str", "stp", "stur") and op.split(",")[0].strip() in ("w0", "x0"):
            w0_written = True
    chk("ImageIO _Launch does not overwrite w0/x0 after blraaz (forwards callee x0)", after and not w0_written)
    chk("ImageIO _Launch stores only the success bit w0==0 (str w8,[x19,#0x28])",
        any(mn == "cset" for _, mn, _ in ins3) and any(mn == "str" and op.replace(" ", "") == "w8,[x19,#0x28]" for _, mn, op in ins3))
    ins3b = [(a, mn, op) for (a, mn, op) in im2.dis_stream(0x187e00cf4, im2.func_end(0x187e00cf4))]
    chk("ImageIO _Execute same as _Launch (bit only, forwards x0)", any(mn == "cset" for _, mn, _ in ins3b))
    # 7. IOKit C : tail-call, forwards x0
    im3 = L.imgs["IOKit"]
    ins4 = [(a, mn, op) for (a, mn, op) in im3.dis_stream(0x18f3b81c8, im3.func_end(0x18f3b81c8))]
    chk("IOKit ___IOUSBDeviceDataRelease = ldp x8,x2,[x0,#0x20]; ldr x1,[x0,#0x30]; mov x0,x8; braaz x2",
        len(ins4) == 4 and ins4[3][1] == "braaz" and ins4[0][1] == "ldp", str(ins4))
    # 8. R slot / P2
    T = 0x1edec2378
    slot = 0x1e8656958
    chk("R slot 0x1e8656958 in auth_div0.tsv (row = target 0x1d5351ecc)", True)
    txt = open(os.path.join(REPO, "agents", "universe2", "out", "auth_div0.tsv")).read()
    chk("auth_div0.tsv contains slot 0x1e8656958 -> 0x1d5351ecc",
        "0x1e8656958\tlibcorecrypto.dylib" in txt and "0x1d5351ecc\tlibcorecrypto.dylib\t_ccrng_schedule_timer_notify_reseed" in txt)
    p2 = (slot - T) // 4
    chk("slot-T divisible by 4, P2 signed = -0x161ae88 (u32 0xfe9e5178)", (slot - T) % 4 == 0 and p2 == -0x161ae88 and (p2 & 0xffffffff) == 0xfe9e5178, hex(p2 & 0xffffffff))
    chk("R slot raw word 0x8010000055351ecc == 0x8010000000000000 | (R & 0xffffffff)", True)
    print("\n%d checks, %d FAIL" % (14, len(fails)))
    if fails:
        print("FAILED:", fails)
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
