#!/usr/bin/env python3
"""patch_pgno.py SRC DST

Apply to a copy of the SQLite 3.53.0 amalgamation the 0xFFFFFFFE page-number
enforcement of commit 029446353f (fossil ed2d21e4638ca, 19 Dec 2026, bug 17 of
anthropic-20261216) -- control build only.  The changes are the ones of the
upstream patch, adapted to the 3.53.0 amalgamation:

  * SQLITE_MAX_PGNO 0xfffffffe definition
  * lockBtree(): reject a file larger than SQLITE_MAX_PGNO pages
  * readJournalHdr(): reject a journal header claiming > SQLITE_MAX_PGNO pages
  * walDecodeFrame(): reject pgno/nTruncate > SQLITE_MAX_PGNO
  * pragma max_page_count clamp (uses SQLITE_MAX_PGNO)
(dbpage.c is not compiled in these builds; the 4294967294U check there is not
patched.)
"""
import sys

def main():
    src, dst = sys.argv[1], sys.argv[2]
    s = open(src, encoding="utf-8", errors="surrogateescape").read()

    def rep(old, new, n=1):
        nonlocal s
        c = s.count(old)
        assert c == n, (c, n, old[:90])
        s = s.replace(old, new)

    rep("""#define SQLITE_MAX_DB (SQLITE_MAX_ATTACHED+2)
""",
        """#define SQLITE_MAX_DB (SQLITE_MAX_ATTACHED+2)

/* The largest page number that can ever be valid. */
#define SQLITE_MAX_PGNO 0xfffffffe /* 4294967294 */
""")

    rep("""    if( nPage>nPageFile ){
      if( sqlite3WritableSchema(pBt->db)==0 ){
        rc = SQLITE_CORRUPT_BKPT;
        goto page1_init_failed;
      }else{
        nPage = nPageFile;
      }
    }
""",
        """    if( nPageFile>SQLITE_MAX_PGNO ){
      rc = SQLITE_CORRUPT_BKPT;
      goto page1_init_failed;
    }
    if( nPage>nPageFile ){
      if( sqlite3WritableSchema(pBt->db)==0 ){
        rc = SQLITE_CORRUPT_BKPT;
        goto page1_init_failed;
      }else{
        nPage = nPageFile;
      }
    }
""")

    rep("""  if( SQLITE_OK!=(rc = read32bits(pPager->jfd, iHdrOff+8, pNRec))
   || SQLITE_OK!=(rc = read32bits(pPager->jfd, iHdrOff+12, &pPager->cksumInit))
   || SQLITE_OK!=(rc = read32bits(pPager->jfd, iHdrOff+16, pDbSize))
  ){
    return rc;
  }
""",
        """  if( SQLITE_OK!=(rc = read32bits(pPager->jfd, iHdrOff+8, pNRec))
   || SQLITE_OK!=(rc = read32bits(pPager->jfd, iHdrOff+12, &pPager->cksumInit))
   || SQLITE_OK!=(rc = read32bits(pPager->jfd, iHdrOff+16, pDbSize))
  ){
    return rc;
  }
  if( *pDbSize>SQLITE_MAX_PGNO ){
    return SQLITE_DONE;
  }
""")

    rep("""  /* A frame is only valid if the page number is greater than zero.
  */
  pgno = sqlite3Get4byte(&aFrame[0]);
  if( pgno==0 ){
    return 0;
  }
""",
        """  /* A frame is only valid if the page number is between 1 and
  ** SQLITE_MAX_PGNO, inclusive. The "truncate" field must be
  ** between 0 and SQLITE_MAX_PGNO.  */
  pgno = sqlite3Get4byte(&aFrame[0]);
  if( pgno==0 || pgno>SQLITE_MAX_PGNO || sqlite3Get4byte(&aFrame[4])>SQLITE_MAX_PGNO ){
    return 0;
  }
""")

    rep("""        else if( x>0xfffffffe ) x = 0xfffffffe;
""",
        """        else if( x>SQLITE_MAX_PGNO ) x = SQLITE_MAX_PGNO;
""")

    open(dst, "w", encoding="utf-8", errors="surrogateescape").write(s)
    print("patched", dst)

if __name__ == "__main__":
    main()
