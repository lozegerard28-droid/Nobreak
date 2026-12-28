#!/usr/bin/env python3
"""patch_fix.py - apply the upstream fix 7386ba0af6949 (git 624cd843d5,
2026-12-27) to an SQLite amalgamation sqlite3.c (3.55.0) for the lab control:
  - fts5StorageDecodeSizeArray: reject a record whose final byte has bit 7 set
        if( nBlob>0 && (aBlob[nBlob-1] & 0x80) ) return 1;
  - fts5ApiColumnSize: only clear FTS5CSR_REQUIRE_DOCSIZE when rc==SQLITE_OK.
Usage: patch_fix.py <in sqlite3.c> <out sqlite3.c>
"""
import sys

def main():
    s = open(sys.argv[1]).read()
    old1 = """  int i;
  int iOff = 0;
  for(i=0; i<nCol; i++){
    if( iOff>=nBlob ) return 1;
    iOff += fts5GetVarint32(&aBlob[iOff], aCol[i]);
  }
  return (iOff!=nBlob);
}"""
    new1 = """  int i;
  int iOff = 0;

  /* If the final varint is truncated, decoding it would read past the end
  ** of the record. */
  if( nBlob>0 && (aBlob[nBlob-1] & 0x80) ) return 1;
  for(i=0; i<nCol; i++){
    if( iOff>=nBlob ) return 1;
    iOff += fts5GetVarint32(&aBlob[iOff], aCol[i]);
  }
  return (iOff!=nBlob);
}"""
    assert s.count(old1) == 1, "decode function pattern not found"
    s = s.replace(old1, new1)
    old2 = """    CsrFlagClear(pCsr, FTS5CSR_REQUIRE_DOCSIZE);
  }
  if( iCol<0 ){"""
    new2 = """    if( rc==SQLITE_OK ) CsrFlagClear(pCsr, FTS5CSR_REQUIRE_DOCSIZE);
  }
  if( iCol<0 ){"""
    assert s.count(old2) == 1, "column-size flag pattern not found"
    s = s.replace(old2, new2)
    open(sys.argv[2], "w").write(s)
    print("patched", sys.argv[2])

if __name__ == "__main__":
    main()
