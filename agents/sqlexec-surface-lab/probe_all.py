#!/usr/bin/env python3
"""probe_all.py - run a list of SQL texts (<= 27 chars) through the OP_SqlExec
payload in the real lab harness and write out/probe_results.tsv.

For each run, extracts:
  - NB_SQLEXEC enter state: nVdbeActive, openFlags, flags (attachCreate/Write, defensive), autoCommit
  - NB_SQLEXEC rc / err (sqlite3_exec return and error message)
  - number of NBSQL_HOOK (xSqllog) calls and their zExpanded text (mini)
  - exit code and NBSEGV presence
"""
import os, sys, re
os.environ.setdefault('WORK', '/tmp/sqlexec-surface-lab')
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import exp_sqlx

SQLS = [
    "SELECT 1",
    "VACUUM INTO '/tmp/x'",
    "VACUUM",
    "ATTACH '/tmp/sqx2.db' AS z",
    "ATTACH '/tmp/sqx1.db' AS z",
    "CREATE TABLE q(a)",
    "INSERT INTO n VALUES(5)",
    "ATTACH(SELECT '/tmp/x')AS z",
    "ATTACH(SELECT*FROM n)AS z",
    "PRAGMA function_list",
    "PRAGMA module_list",
    "PRAGMA database_list",
    "PRAGMA compile_options",
    "PRAGMA writable_schema=ON",
    "PRAGMA query_only=ON",
    "PRAGMA temp_store=2",
    "PRAGMA hard_heap_limit=10",
    "PRAGMA soft_heap_limit=10",
    "PRAGMA shrink_memory",
    "PRAGMA optimize",
    "PRAGMA wal_checkpoint",
    "PRAGMA integrity_check",
    "PRAGMA user_version=5",
    "PRAGMA application_id=5",
    "PRAGMA journal_mode=WAL",
    "PRAGMA cache_size=1",
    "PRAGMA mmap_size=0",
    "PRAGMA trusted_schema=ON",
    "PRAGMA analysis_limit=10",
    "PRAGMA threads=1",
    "PRAGMA secure_delete=ON",
    "PRAGMA cell_size_check=1",
    "PRAGMA count_changes=1",
    "PRAGMA locking_mode=EXCL",
    "PRAGMA page_size=1024",
    "PRAGMA auto_vacuum=1",
    "PRAGMA schema_version=5",
    "PRAGMA data_version",
    "PRAGMA freelist_count",
    "PRAGMA page_count",
    "PRAGMA max_page_count=1",
    "PRAGMA main.journal_mode",
    "PRAGMA main.page_count",
    "SELECT 1;SELECT 2",
    "SELECT 1;SELECT 2;SELECT 3",
]


def parse(res):
    d = {'enter': '', 'rc': '', 'err': '', 'n_active': '', 'openflags': '', 'flags': '', 'auto': '',
         'hooks': len(res['hooks']), 'hook_sql': ' | '.join(
             (h.split('sql=', 1)[1] if 'sql=' in h else '') for h in res['hooks'])}
    for l in res['sqlexec']:
        if ' enter ' in l:
            d['enter'] = l.split(' enter ', 1)[1]
            m = re.search(r'nVdbeActive=(\d+)', l); d['n_active'] = m.group(1) if m else ''
            m = re.search(r'openFlags=(\S+)', l); d['openflags'] = m.group(1) if m else ''
            m = re.search(r'autoCommit=(\d+)', l); d['auto'] = m.group(1) if m else ''
            m = re.search(r'flags=(\S+)', l); d['flags'] = m.group(1) if m else ''
        elif ' rc=' in l:
            m = re.search(r'rc=(-?\d+) err=\[(.*?)\] sql=\[(.*?)\] nVdbeActive=(\d+)', l)
            if m:
                d['rc'] = m.group(1); d['err'] = m.group(2); d['n_active_after'] = m.group(4)
    return d


def main():
    outdir = os.path.join(HERE, 'out')
    os.makedirs(outdir, exist_ok=True)
    rows = []
    for i, sql in enumerate(SQLS):
        if len(sql) > 27:
            print('SKIP too long', len(sql), sql); continue
        ntext = None
        if sql == "ATTACH(SELECT*FROM n)AS z":
            ntext = '/tmp/sqx1.db'
        tag = 'p%02d' % i
        res = exp_sqlx.run_sql(tag, sql, quiet=True, n_text=ntext)
        d = parse(res)
        rows.append((tag, sql, len(sql), d, res['exit'], res['segv']))
        print('%-4s len=%2d rc=%-3s hooks=%d act=%s/%s open=%s | %-27s | %s' % (
            tag, len(sql), d['rc'] or '?', d['hooks'], d['n_active'], d.get('n_active_after', '?'),
            d['openflags'] or '?', sql, (d['err'] or '')[:70]))
    tsv = os.path.join(outdir, 'probe_results.tsv')
    with open(tsv, 'w') as f:
        f.write('tag\tsql\tlen\tenter_rc\terr\thooks\thook_sql\tnVdbeActive_before\tnVdbeActive_after\topenFlags\tflags\tautoCommit\texit\tsegv\n')
        for (tag, sql, ln, d, ex, segv) in rows:
            f.write('\t'.join([tag, sql, str(ln), d['rc'], d['err'], str(d['hooks']), d['hook_sql'],
                               d['n_active'], d.get('n_active_after', ''), d['openflags'], d['flags'],
                               d['auto'], str(ex), segv]) + '\n')
    print('wrote', tsv)


if __name__ == '__main__':
    main()
