#!/usr/bin/env python3
"""Arithmetic model for the IOHIDFamily integer overflow fixed in 27.4b1.

NOT a PoC. It only shows the numbers of the hypothesis described in RAPPORT.md
section 2: a usage-range value element whose sub-element start bit wraps in
32 bits (newSubElement in 27.3), so the range check of processReport
(start + bits*count > reportBits, 32-bit madd) also wraps and readReportBits
is called with a start bit far outside the report buffer.

Model of 27.3 (from disassembly + Apple OSS source):
  - valueElement / newSubElement: _reportStartBit = S0 + idx * B   (32-bit, no check)
  - sub-element: _reportCount = 1 (init default), _reportBits = B
  - processReport: skip if (S + B*C) mod 2^32 > reportBits
  - readReportBits(src, dst, bits=B, start=S): reads src[(S>>3) + ...]
  - element value buffer size ~= ceil(B*C/32)*4 + header (one per sub-element)
"""

def model(name, B, C, S0, idx, report_bits):
    S = (S0 + idx * B) & 0xFFFFFFFF
    S_mul = (B * C) & 0xFFFFFFFF
    precheck = (S + S_mul) & 0xFFFFFFFF
    words = (B * C + 31) // 32
    val_sz = 32 + max(0, words - 1) * 4      # header ~32 B (approximation)
    capacity = idx * (val_sz if words > 1 else 32)  # sub-elements 1..idx (+ parent)
    passes = precheck <= report_bits
    print("== %s ==" % name)
    print("  B (reportSize bits) = %#x (%d), C = %d, S0 = %d, idx = %#x" % (B, B, C, S0, idx))
    print("  S = (S0 + idx*B) mod 2^32      = %#010x (%d)" % (S, S))
    print("  (S + B*C) mod 2^32             = %#010x (%d)" % (precheck, precheck))
    print("  reportBits (actual report)     = %d" % report_bits)
    print("  processReport bounds check passes? %s" % passes)
    if passes:
        print("  readReportBits src byte offset = S>>3 = %#x (%d MiB past reportData)" % (S >> 3, (S >> 3) >> 20))
        print("  bytes read                     = %d" % ((B + 7) // 8))
    print("  approx kernel capacity for sub-element values 1..idx = %.1f MiB" % (capacity / (1024.0 * 1024.0)))
    print()

# Variant A: no report ID byte (S0 = 0), Report Size 0x10001 bits, Report Count 1,
# Usage Minimum 0 / Usage Maximum 0xFFFF (range of 65536 usages: idx 1..65535).
# The device sends a report of 0x10000 bits (8192 bytes) -> precheck == reportBits.
model("A: S0=0, max-length report", B=0x10001, C=1, S0=0, idx=0xFFFF, report_bits=0x10000)

# Variant B: Report ID 1 (S0 = 8), Report Size 0x10000 (even), same 65536-usage
# range; the device sends a short 1-byte report (only the report ID):
# (8 + 0xFFFF*0x10000) mod 2^32 = 0xFFFF0008, + 0x10000 wraps to 8 == reportBits.
model("B: S0=8, short 1-byte report", B=0x10000, C=1, S0=8, idx=0xFFFF, report_bits=8)

# Variant C: smaller B needs a larger idx? Constraint idx*B >= 2^32 gives the
# same ~512 MiB capacity: show B=0x20001, idx=0x7FFF.
model("C: B=0x20001, idx=0x7FFF (S0=0)", B=0x20001, C=1, S0=0, idx=0x7FFF, report_bits=0x10000)
