#!/usr/bin/env python3
"""check_all.py - replay the whole sqlexec-surface-lab lab experiment and
assert the key facts.  Exit 0 iff every check passes.

Steps:
  1. build /tmp/sqlexec-surface-lab/sim_sqllog if needed (WORK=/tmp/sqlexec-surface-lab sh build.sh)
  2. probe_all.py  (46 SQL texts <= 27 chars through the real OP_SqlExec payload)
  3. test_attach_read.py (ATTACH + row read from an existing DB, 27 chars)
  4. extra: load_extension, hard_heap_limit
"""
import os, sys, re, subprocess
os.environ.setdefault('WORK', '/tmp/sqlexec-surface-lab')
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

PASS = []
FAIL = []


def chk(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('PASS  %s' % name)
    else:
        FAIL.append(name)
        print('FAIL  %s  %s' % (name, detail))


def parse_tsv(path):
    d = {}
    with open(path) as f:
        hdr = f.readline().rstrip('\n').split('\t')
        for l in f:
            p = l.rstrip('\n').split('\t')
            if len(p) < len(hdr):
                p += [''] * (len(hdr) - len(p))
            d[p[0]] = dict(zip(hdr, p))
    return d


def main():
    if not os.path.exists(os.path.join(os.environ['WORK'], 'sim_sqllog')):
        subprocess.run(['sh', os.path.join(HERE, 'build.sh')], check=True,
                       env=dict(os.environ, WORK=os.environ['WORK']))
    import probe_all, test_attach_read, exp_sqlx
    for f in ('/tmp/sqx1.db', '/tmp/s1.db'):
        pass  # created by run_all.sh
    probe_all.main()
    test_attach_read.main()
    rows = parse_tsv(os.path.join(HERE, 'out', 'probe_results.tsv'))
    ar = parse_tsv(os.path.join(HERE, 'out', 'attach_read.tsv'))

    def R(tag):
        return rows[tag]

    chk('p00 SELECT 1 rc=0 hooks=1', R('p00')['enter_rc'] == '0' and R('p00')['hooks'] == '1')
    chk('enter state: openFlags=0x1 attachCreate=1 attachWrite=1 defensive=0 autoCommit=0',
        R('p00')['openFlags'] == '0x1' and R('p00')['flags'] == '0x708044a6e1' and R('p00')['autoCommit'] == '0',
        str(R('p00')))
    chk('p01 VACUUM INTO nested -> rc=1 cannot VACUUM from within a transaction',
        R('p01')['enter_rc'] == '1' and 'cannot VACUUM from within a transaction' in R('p01')['err'])
    chk('p02 VACUUM -> rc=1 cannot VACUUM from within a transaction',
        R('p02')['enter_rc'] == '1' and 'cannot VACUUM from within a transaction' in R('p02')['err'])
    chk('p03 ATTACH new path -> rc=14 unable to open database',
        R('p03')['enter_rc'] == '14' and 'unable to open database: /tmp/sqx2.db' in R('p03')['err'])
    chk('p04 ATTACH existing DB -> rc=0 hooks=1',
        R('p04')['enter_rc'] == '0' and R('p04')['hooks'] == '1')
    chk('p05 CREATE TABLE -> rc=8 readonly',
        R('p05')['enter_rc'] == '8' and 'readonly' in R('p05')['err'])
    chk('p06 INSERT -> rc=8 readonly',
        R('p06')['enter_rc'] == '8' and 'readonly' in R('p06')['err'])
    chk('p07 ATTACH(SELECT literal) -> rc=14 path resolved',
        R('p07')['enter_rc'] == '14' and 'unable to open database: /tmp/x' in R('p07')['err'])
    chk('p08 ATTACH(SELECT*FROM n) path from main table -> rc=0 hooks=1',
        R('p08')['enter_rc'] == '0' and R('p08')['hooks'] == '1')
    chk('p09 function_list rc=0 hooks=1', R('p09')['enter_rc'] == '0' and R('p09')['hooks'] == '1')
    chk('p10 module_list rc=0 hooks=1', R('p10')['enter_rc'] == '0' and R('p10')['hooks'] == '1')
    chk('p19 optimize -> rc=8 readonly', R('p19')['enter_rc'] == '8')
    chk('p20 wal_checkpoint -> rc=6 locked', R('p20')['enter_rc'] == '6')
    chk('p21 integrity_check -> rc=1, 2 nested hooks', R('p21')['enter_rc'] == '1' and R('p21')['hooks'] == '2')
    chk('p22 user_version=5 -> rc=8 readonly', R('p22')['enter_rc'] == '8')
    chk('p23 application_id=5 -> rc=8 readonly', R('p23')['enter_rc'] == '8')
    chk('p24 journal_mode=WAL -> rc=1 in transaction', R('p24')['enter_rc'] == '1' and 'transaction' in R('p24')['err'])
    chk('p36 schema_version=5 -> rc=8 readonly', R('p36')['enter_rc'] == '8')
    chk('p13 writable_schema=ON accepted rc=0', R('p13')['enter_rc'] == '0')
    chk('p43 2 statements -> 2 hooks', R('p43')['hooks'] == '2')
    chk('p44 3 statements -> 3 hooks', R('p44')['hooks'] == '3')
    chk('p16 hard_heap_limit=10 rc=0 hooks=0 (zExpanded alloc fails)',
        R('p16')['enter_rc'] == '0' and R('p16')['hooks'] == '0')

    # attach_read
    chk('ar_a ATTACH+SELECT row read -> rc=1 integer overflow, 1 hook',
        ar['ar_a']['rc'] == '1' and ar['ar_a']['err'] == 'integer overflow' and ar['ar_a']['hooks'] == '1',
        str(ar['ar_a']))
    chk('ar_b same SQL, empty table -> rc=0, 2 hooks',
        ar['ar_b']['rc'] == '0' and ar['ar_b']['hooks'] == '2', str(ar['ar_b']))

    # extras
    r = exp_sqlx.run_sql('x_le', "SELECT load_extension('x')", quiet=True)
    rc = err = ''
    for l in r['sqlexec']:
        m = re.search(r'rc=(-?\d+) err=\[(.*?)\] sql=', l)
        if m:
            rc, err = m.group(1), m.group(2)
    chk('load_extension -> rc=1 not authorized', rc == '1' and err == 'not authorized', rc + ' ' + err)
    r = exp_sqlx.run_sql('x_hh', 'PRAGMA hard_heap_limit=1000000', quiet=True)
    chk('hard_heap_limit=1000000 -> hooks=1', len(r['hooks']) == 1)

    print('\n%d PASS, %d FAIL' % (len(PASS), len(FAIL)))
    if FAIL:
        print('ALL CHECKS PASSED' if not FAIL else 'FAILURES: ' + ', '.join(FAIL))
        return 1
    print('ALL CHECKS PASSED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
