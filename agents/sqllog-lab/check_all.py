#!/usr/bin/env python3
"""check_all.py - replay every sqllog-lab experiment and assert the facts.

Runs (lab x86_64, SQLite 3.54.0, -no-pie, no PAC, XZone sim):
  e1        OP_SqlExec "SELECT 1"            -> 1 xSqllog call, iStmt=1, "-- SELECT 1"
  e2        OP_SqlExec "SELECT 1; SELECT 2"  -> 2 calls (one per statement)
  e3        SELECT 'AAAA...' (25 chars)      -> zExpanded length 28 (= 3 + 25)
  e4        pSqllogArg = 0xfffffffffffffff0  -> 64-bit arg exact
  e6        pSqllogArg = 0                   -> arg 0 exact
  e5        3 statements                     -> 3 calls
  e9        PRAGMA user_version              -> 1 call (len 22)
  ctrl_null xSqllog = NULL                   -> 0 call
  ctrl_halt Halt(0) alone, no OP_SqlExec     -> 0 call (crash in VdbeHalt before reset)
  r00..r11  12 independent runs of e1        -> 12/12
  e8        CREATE TABLE zz(x)               -> 0 call (SQLITE_READONLY, rc=8)
"""
import os, sys
import common, exp_sqllog as ex

FAIL = []
def need(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        FAIL.append(msg)

def log(tag):
    return open(os.path.join(common.HERE, 'logs', '%s.err' % tag)).read()

pa = common.probe()
T = pa['xlog']
print('probe: xlog=%#x plogarg=%#x xsqllog=%#x psqllogarg=%#x target=%#x sql_text=%#x'
      % (T, pa['plogarg'], pa['xsqllog'], pa['psqllogarg'], pa['target'], pa['sql_text']))
need(pa['xsqllog'] == T + 0x10 and pa['psqllogarg'] == T + 0x18,
     'sqlite3Config layout: xSqllog = xLog+0x10, pSqllogArg = xLog+0x18 (ENABLE_SQLLOG)')

# ---- e1: single statement
p, pa, ok = ex.run_sql(tag='e1', sql_text='SELECT 1', dump=True, trace=1, quiet=True)
d = ex.summarize('e1')
need(ok, 'e1 framing ok')
need(d.get('hits') == '1' and d.get('by1') == '1', 'e1: 1 hook call, iStmt=1 (got hits=%s by1=%s)'
     % (d.get('hits'), d.get('by1')))
need(d.get('last_arg') == '0x1122334455667788', 'e1: pSqllogArg passed exactly (%s)' % d.get('last_arg'))
need('NBSQL_HOOK n=1 pArg=0x1122334455667788' in log('e1') and 'iStmt=1 len=11 sql=-- SELECT 1' in log('e1'),
     'e1: xSqllog(pArg, db, zExpanded="-- SELECT 1", 1)')

# ---- e2: two statements
p, pa, ok = ex.run_sql(tag='e2', sql_text='SELECT 1; SELECT 2', dump=False, trace=1, quiet=True)
d = ex.summarize('e2')
need(d.get('hits') == '2' and d.get('by1') == '2', 'e2: 2 statements -> 2 hook calls (hits=%s)' % d.get('hits'))
need('sql=-- SELECT 1;' in log('e2') and 'sql=-- SELECT 2' in log('e2'), 'e2: zExpanded per statement')

# ---- e3: long literal
p, pa, ok = ex.run_sql(tag='e3', sql_text="SELECT 'AAAAAAAAAAAAAAAA'", dump=False, trace=1, quiet=True)
d = ex.summarize('e3')
need(ok and d.get('hits') == '1' and d.get('min_len') == '28' and d.get('max_len') == '28',
     'e3: zExpanded len=28 = "-- " + 25-char SQL (min=%s max=%s)' % (d.get('min_len'), d.get('max_len')))
need("sql=-- SELECT 'AAAAAAAAAAAAAAAA'" in log('e3'), 'e3: attacker SQL text appears verbatim (prefixed "-- ")')

# ---- e4: 64-bit arg
p, pa, ok = ex.run_sql(tag='e4', sql_text='SELECT 1', arg=0xfffffffffffffff0, dump=False, trace=1, quiet=True)
d = ex.summarize('e4')
need(d.get('hits') == '1' and d.get('last_arg') == '0xfffffffffffffff0', 'e4: 64-bit pSqllogArg exact (%s)' % d.get('last_arg'))

# ---- e6: arg = 0
p, pa, ok = ex.run_sql(tag='e6', sql_text='SELECT 1', arg=0, dump=False, trace=1, quiet=True)
d = ex.summarize('e6')
need(d.get('hits') == '1' and d.get('last_arg') == '0x0000000000000000', 'e6: pSqllogArg=0 passed as 0 (%s)' % d.get('last_arg'))

# ---- e5: three statements
p, pa, ok = ex.run_sql(tag='e5', sql_text='SELECT 1; SELECT 2; SELECT 3', dump=False, trace=1, quiet=True)
d = ex.summarize('e5')
need(d.get('hits') == '3' and d.get('by1') == '3', 'e5: 3 statements -> 3 hook calls (hits=%s)' % d.get('hits'))

# ---- e9: PRAGMA
p, pa, ok = ex.run_sql(tag='e9', sql_text='PRAGMA user_version', dump=False, trace=1, quiet=True)
d = ex.summarize('e9')
need(d.get('hits') == '1' and d.get('min_len') == '22', 'e9: PRAGMA user_version -> 1 call len=22 (hits=%s len=%s)'
     % (d.get('hits'), d.get('min_len')))

# ---- control: xSqllog = NULL (no write of a function pointer)
p, pa, ok = ex.run_sql(tag='ctrl_null', sql_text='SELECT 1', xsqllog=0, dump=False, trace=1, quiet=True)
d = ex.summarize('ctrl_null')
need(d.get('hits') == '0', 'ctrl_null: xSqllog=NULL -> 0 call (hits=%s)' % d.get('hits'))

# ---- control: Halt(0) alone (no OP_SqlExec) -> no statement reset before the crash
p, pa, ok = ex.run(tag='ctrl_halt0', halt_rc=0, trace=1, quiet=True)
d = ex.summarize('ctrl_halt0')
need(d.get('hits') == '0', 'ctrl_halt0: Halt(0) without OP_SqlExec -> 0 call (hits=%s)' % d.get('hits'))

# ---- e8: DDL fails (main connection is READONLY)
p, pa, ok = ex.run_sql(tag='e8', sql_text='CREATE TABLE zz(x)', dump=False, trace=1, quiet=True)
d = ex.summarize('e8')
need(d.get('hits') == '0', 'e8: CREATE TABLE (READONLY main db) -> 0 call (hits=%s)' % d.get('hits'))

# ---- 12 independent runs of e1
nok = 0
for k in range(12):
    tag = 'r%02d' % k
    ex.run_sql(tag=tag, sql_text='SELECT 1', dump=False, trace=0, quiet=True)
    d = ex.summarize(tag)
    if d.get('hits') == '1' and d.get('by1') == '1' and d.get('last_arg') == '0x1122334455667788':
        nok += 1
need(nok == 12, 'repeat: %d/12 runs with 1 hook call and exact arg' % nok)

print()
if FAIL:
    print('FAILED: %d check(s)' % len(FAIL))
    sys.exit(1)
print('ALL CHECKS PASSED')
