#!/usr/bin/env python3
"""patch_xz_extra.py <sqlite3_xz_trace.c> <out.c>

Ajoute, pour le harnais XZone (nday-0112-prims), un rapport nb_report_overflow
a la fin de fts5SegiterPoslist (Issues 3/4) quand pBuf->n depasse pBuf->nSpace.
A appliquer APRES patch_trace.py et patch_sim_xz.py (les symboles nb_* sont
fournis par tools/xz_sim.c).

Usage : patch_xz_extra.py <in.c> <out.c>
"""
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
s = src.read_text()

old = """    fprintf(stderr, "[T34] segiter detail=%d nPos=%d n=%d cap=%d\\n",
            p->pConfig->eDetail, pSeg->nPos, pBuf->n, pBuf->nSpace);
"""
new = old + """    if( pBuf->n>pBuf->nSpace ){
      nb_report_overflow(pBuf->p, (size_t)pBuf->nSpace, (size_t)pBuf->nSpace,
                         &pBuf->p[pBuf->nSpace], (size_t)(pBuf->n-pBuf->nSpace),
                         (long long)pSeg->iRowid);
    }
"""
assert s.count(old) == 1, s.count(old)
s = s.replace(old, new)
dst.write_text(s)
print("patched", dst)
