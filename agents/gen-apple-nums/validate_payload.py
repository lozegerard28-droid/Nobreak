#!/usr/bin/env python3
"""validate_payload.py - decode a 901-byte VdbeOp payload slot by slot and check
it against a numbering table (apple | vanilla) and optionally against the
JSON sidecar produced by gen_stage2.py.

Checks:
  - file size == 901 (or --size)
  - bytes 864..887 (apCsr[0..2] of the real Vdbe) are zero
  - every complete slot (0..21) decodes to a named opcode in the table
  - with --expect FILE.json: first len(ops) slots match name + operands
  - framing: fts5PoslistFilterCallback emulation keeps the payload unchanged
  - prints the VdbeExec handler VA of each executed slot when the table
    carries handlers (apple_handlers.tsv)

Run: python3 validate_payload.py FILE.bin --nums apple [--expect FILE.json]
     python3 validate_payload.py --selftest
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import vdbeop  # noqa: E402


def check_file(path, nums="apple", expect=None, size=vdbeop.PAYLOAD_SIZE, verbose=True):
    tbl = vdbeop.load_table(nums)
    pay = open(path, "rb").read()
    exp_spec = None
    problems = []
    if expect:
        meta = json.load(open(expect))
        exp_spec = meta.get("ops")
        if exp_spec is not None and len(exp_spec) == 0:
            exp_spec = None
        if meta.get("nums") and meta["nums"] != nums:
            problems.append("sidecar nums=%s but --nums=%s" % (meta["nums"], nums))
    ok, vprob, slots = vdbeop.validate_payload(pay, tbl, expected=exp_spec, size=size)
    problems += vprob
    okf, est, out = vdbeop.check_framing(pay)
    if not okf:
        problems.append("framing not transparent (est=%d outlen=%d)" % (est, len(out)))
    if verbose:
        print("file  : %s (%d bytes)" % (path, len(pay)))
        print("table : %s (%d names)" % (nums, len(tbl)))
        for d in slots:
            print("  " + vdbeop.fmt_slot(d, tbl))
        nz = sum(1 for b in pay[vdbeop.APCSR_OFF:vdbeop.APCSR_OFF + vdbeop.APCSR_LEN] if b)
        print("apCsr bytes 864..887 non-zero: %d" % nz)
        print("framing: %s (est=%d)" % (okf, est))
        if exp_spec is not None:
            print("expected ops from sidecar: %d" % len(exp_spec))
        if problems:
            for p in problems:
                print("PROBLEM:", p)
        print("RESULT: %s" % ("VALID" if not problems else "INVALID"))
    return (len(problems) == 0), problems, slots


def selftest():
    """Generate both xlog_gadget payloads, write to out/, validate them again
    from disk, and check the Apple/vanilla differences are what we expect."""
    import gen_stage2
    os.makedirs(os.path.join(HERE, "out", "payloads"), exist_ok=True)
    res = {}
    for nums in ("apple", "vanilla"):
        a = argparse.Namespace(slide=0, pivot=301, T=0, a0=gen_stage2.A0_DEFAULT,
                               sgadget=gen_stage2.W_G, st=gen_stage2.W_T, sf=gen_stage2.W_F8,
                               sfn=None, arg=0x1122334455667788, arg0=0x1ef3aaa80 + 0x40,
                               arg1=0x1122334455667788)
        a.sfn = a.st
        p = gen_stage2.plan_xlog_gadget(a)
        r = gen_stage2.make_plan_payload(p, nums=nums, trampoline=0)
        fn = os.path.join(HERE, "out", "payloads", "xlog_gadget_%s.bin" % nums)
        open(fn, "wb").write(r["payload"])
        gen_stage2.write_sidecar(r, fn, fn[:-4] + ".json")
        ok, prob, slots = check_file(fn, nums=nums, expect=fn[:-4] + ".json", verbose=False)
        res[nums] = (r, ok, prob, slots)
        print("%s: opcodes=%d size=%d framing=%s valid=%s sha256=%s"
              % (nums, r["nslots"], r["size"], r["framing"], ok, r["sha256"][:16]))
        for q in prob:
            print("  PROBLEM:", q)
    # cross-check: the only byte differences between the two payloads are opcode bytes
    pa = res["apple"][0]["payload"]
    pv = res["vanilla"][0]["payload"]
    diffs = [i for i in range(len(pa)) if pa[i] != pv[i]]
    opcode_pos = [s * 40 for s in range(12)]
    other = [i for i in diffs if i not in opcode_pos]
    print("byte diffs apple vs vanilla: %d (opcode bytes: %d, elsewhere: %d)"
          % (len(diffs), len([i for i in diffs if i in opcode_pos]), len(other)))
    ok = all(v[1] for v in res.values()) and not other
    print("SELFTEST %s" % ("OK" if ok else "FAILED"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pay", nargs="?")
    ap.add_argument("--nums", choices=("apple", "vanilla"), default="apple")
    ap.add_argument("--expect", default=None)
    ap.add_argument("--size", type=int, default=vdbeop.PAYLOAD_SIZE)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.pay:
        ap.error("payload file required (or --selftest)")
    ok, problems, _ = check_file(a.pay, nums=a.nums, expect=a.expect, size=a.size)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
