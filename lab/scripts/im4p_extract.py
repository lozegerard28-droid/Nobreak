#!/usr/bin/env python3
"""Décompresse un fichier IM4P Apple (SPTM, TXM, kernelcache) en binaire brut.

Usage : PYTHONPATH=research/.pylib python3 lab/scripts/im4p_extract.py <source> <sortie>
"""
import sys

import lzfse


def main():
    src, dst = sys.argv[1], sys.argv[2]
    data = open(src, "rb").read()
    start = data.find(b"bvx2")
    if start < 0:
        raise SystemExit("pas de flux LZFSE (bvx2) trouvé dans " + src)
    out = lzfse.decompress(data[start:])
    with open(dst, "wb") as f:
        f.write(out)
    print(f"{dst}: {len(out)} octets, magie {out[:4].hex()}")


if __name__ == "__main__":
    main()
