#!/usr/bin/env python3
"""test_attach_read.py - can OP_SqlExec (READONLY VACUUM connection) attach an
existing SQLite DB and actually READ its rows, within the 22-slot payload
budget (SQL <= 27 chars)?

Recipe (27 chars exactly):
  ATTACH'a'AS z;SELECT*FROM q
  - 'a' is a relative path in the process cwd (file created by make_dbs());
  - file 'a' : table r(x) with 1 row (-9223372036854775808)
               + view q AS SELECT abs(x) FROM r
    -> reading one row raises "integer overflow" (abs of INT64_MIN);
  - file 'b' : same schema, table r(x) EMPTY -> no row -> no error.
  - main (forged DB) has no object named q, so unqualified q resolves in the
    attached schema z.
Expected:
  ar_a : rc=1 "integer overflow", 1 hook (the ATTACH statement only)
  ar_b : rc=0, 2 hooks (ATTACH + SELECT)
"""
import os, sys, sqlite3
os.environ.setdefault('WORK', '/tmp/sqlexec-surface-lab')
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import exp_sqlx

ATT = os.path.join(os.environ['WORK'], 'att')
SQL = "ATTACH'a'AS z;SELECT*FROM q"


def make_dbs():
    os.makedirs(ATT, exist_ok=True)
    for name, nrow in [('a', 1), ('b', 0)]:
        p = os.path.join(ATT, name)
        if os.path.exists(p):
            os.remove(p)
        c = sqlite3.connect(p)
        c.execute("CREATE TABLE r(x)")
        if nrow:
            c.execute("INSERT INTO r VALUES(-9223372036854775808)")
        c.execute("CREATE VIEW q AS SELECT abs(x) FROM r")
        c.commit()
        c.close()


def main():
    make_dbs()
    out = []
    for tag, sql in [('ar_a', SQL), ('ar_b', SQL.replace("'a'", "'b'"))]:
        r = exp_sqlx.run_sql(tag, sql, quiet=True, cwd=ATT)
        rc = err = ''
        for l in r['sqlexec']:
            if ' rc=' in l:
                import re
                m = re.search(r'rc=(-?\d+) err=\[(.*?)\] sql=\[(.*?)\]', l)
                if m:
                    rc, err = m.group(1), m.group(2)
        hs = [h.split('sql=', 1)[1] for h in r['hooks']]
        out.append((tag, sql, len(sql), rc, err, len(hs), hs))
        print('%-6s len=%2d rc=%-3s hooks=%d err=%s' % (tag, len(sql), rc, len(hs), err))
        for h in hs:
            print('        hook:', h[:80])
    with open(os.path.join(HERE, 'out', 'attach_read.tsv'), 'w') as f:
        f.write('tag\tsql\tlen\trc\terr\thooks\thook_sql\n')
        for (tag, sql, ln, rc, err, nh, hs) in out:
            f.write('%s\t%s\t%d\t%s\t%s\t%d\t%s\n' % (tag, sql, ln, rc, err, nh, ' | '.join(hs)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
