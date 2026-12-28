#!/usr/bin/env python3
"""varint_model.py - Python port of sqlite3Fts5GetVarint (64-bit slow path),
used to predict the value the FTS5 docsize decoder stores in aCol[i] for a
truncated varint whose continuation bytes come from beyond the record."""
def fts5_getvarint(p):
    a = p[0]
    if not a & 0x80: return 1, a
    b = p[1]
    if not b & 0x80: return 2, ((a & 0x7f) << 7) | b
    a = (a << 14) | p[2]
    if not a & 0x80: return 3, (a & 0x001fc07f) | ((b & 0x7f) << 7)
    a &= 0x001fc07f; b = (b << 14) | p[3]
    if not b & 0x80: return 4, (a << 7) | (b & 0x001fc07f)
    b &= 0x001fc07f; s = a; a = (a << 14) | p[4]
    if not a & 0x80: return 5, ((s >> 18) << 32) | (a | (b << 7))
    s = (s << 7) | b; b = (b << 14) | p[5]
    if not b & 0x80: return 6, ((s >> 18) << 32) | (((a & 0x001fc07f) << 7) | b)
    a = (a << 14) | p[6]
    if not a & 0x80: return 7, ((s >> 11) << 32) | ((a & 0xf01fc07f) | ((b & 0x001fc07f) << 7))
    a &= 0x001fc07f; b = (b << 14) | p[7]
    if not b & 0x80: return 8, ((s >> 4) << 32) | ((a << 7) | (b & 0xf01fc07f))
    a = (a << 15) | p[8]
    b = (b & 0x001fc07f) << 8
    a |= b
    s = (s << 4) | ((p[4] & 0x7f) >> 3)
    return 9, ((s << 32) | a)

def predict(last_bytes, pad, total_len=9):
    """last_bytes = in-record bytes of the truncated varint; then pad bytes.
    Returns (nbytes_read, aCol_value) as sqlite3Fts5GetVarint32(&aBlob[iOff]) does."""
    p = (list(last_bytes) + [pad] * 16)[:total_len]
    n, v = fts5_getvarint(p)
    if n == 1: return 1, v
    if n == 2: return 2, ((last_bytes[0] & 0x7f) << 7) | (p[1])
    if n == 3:
        a2 = ((last_bytes[0] << 14) | p[2]) & 0xffffffff
        return 3, (a2 & 0x001fc07f) | ((p[1] & 0x7f) << 7)
    return n, v & 0x7fffffff

if __name__ == "__main__":
    import sys
    pad = int(sys.argv[2], 0)
    last = bytes.fromhex(sys.argv[1])
    n, v = predict(last, pad)
    print("n=%d value=%d (0x%x)" % (n, v, v))
