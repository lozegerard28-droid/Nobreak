#!/bin/sh
# Control build: SQLite 3.53.0 + upstream fix 8a7ca3d (i64 casts + nReq>0x7FFFFFFF guard)
# -> bin/sqlite3_353_fix.  Usage: build_fix_control.sh [bin_dir] [amalg_dir]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${1:-/tmp/fts5-154742/bin}
AMAL=${2:-/tmp/nb-sq/sqlite-amalgamation-3530000}
mkdir -p "$BIN"
python3 - "$AMAL/sqlite3.c" "$BIN/sqlite3_353_fix.c" <<'PY'
import sys
s=open(sys.argv[1]).read()
old1="""  nReq = sqlite3Fts3VarintLen(nPrefix) +    /* varint containing prefix size */"""
new1="""  nReq = (i64)sqlite3Fts3VarintLen(nPrefix) + /* varint containing prefix size */"""
assert s.count(old1)==1; s=s.replace(old1,new1)
old2="""    nReq = 1 +                              /* varint containing prefix size */"""
new2="""    nReq = (i64)1 +                         /* varint containing prefix size */"""
assert s.count(old2)==1; s=s.replace(old2,new2)
old3="""      nDoclist;                             /* Doclist data */
  }

  /* Increase the total number of bytes written to account for the new entry. */"""
new3="""      nDoclist;                             /* Doclist data */
  }
  if( nReq>0x7FFFFFFF ) return FTS_CORRUPT_VTAB;

  /* Increase the total number of bytes written to account for the new entry. */"""
assert s.count(old3)==1; s=s.replace(old3,new3)
open(sys.argv[2],"w").write(s)
PY
gcc -O1 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0 -DSQLITE_ENABLE_DBPAGE_VTAB -o "$BIN/sqlite3_353_fix" "$BIN/sqlite3_353_fix.c" "$AMAL/shell.c" -lm
echo "built $BIN/sqlite3_353_fix"
