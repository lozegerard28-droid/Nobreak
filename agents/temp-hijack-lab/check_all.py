#!/usr/bin/env python3
"""check_all.py - replay the temp-hijack-lab experiments and assert the facts.

Lab only (Linux x86_64, SQLite 3.54.0, no PAC, XZone sim).  Binaries built by
build.sh into $WORK (=/tmp/temp-hijack-lab).

  plain (tprobe = pristine amalgamation, -DNB_NO_TMPFILE = Darwin parity):
    P1..P6  small temp objects -> no temp file (spill-only rule)
    P7/P8   CREATE TEMP TABLE + 3 MB blob, unlink blocked (LD_PRELOAD
            stand-in for the aSyscall[16] hijack) -> leftover etilqs_* file,
            valid SQLite DB, table t, 1 row of 3,000,000 bytes (crash and
            graceful close)
    P9      sorter spill on a 12.9 MB table (named etilqs_* file) : normal ->
            unlinked immediately; blocked -> 12.5 MB leftover (PMA records)
    P10     PRAGMA temp_store_directory: length counts, setter works (temp
            file in the chosen dir), bare value = syntax error, read = rc 0
  harness (sim_temp = agents/sqllog-lab chain + patch_temp.py + NB_NO_TMPFILE):
    H1      OP_SqlExec "SELECT 1" + xSqllog                 -> 1 hook
    H2      OP_SqlExec "CREATE TEMP TABLE t(a)" + xSqllog   -> 1 hook, NO temp file
    H3      payload writes aSyscall[16].pCurrent := nb_ret_nonzero (2 SetCookie)
    H4      "INSERT INTO t VALUES(1)"                       -> 0 hook (no such table)
    H5      "SELECT*FROM b,c ORDER BY 1" + xSqllog (22 slots): hook 1, named temp
            file created, unlink rc 0 -> no leftover
    H6      same SQL + payload aSyscall write (20 slots, no xSqllog): unlink rc
            4096 (hijacked) -> leftover etilqs_* (~9 MB, PMA records)
    H7      same SQL + xSqllog + hijack set at startup (run_harn asys_env, 22 slots):
            hook 1 + leftover
    H8      H6 repeated 5x -> 5/5 leftovers with distinct names
    H9      H6 with TMPDIR unset -> /var/tmp/etilqs_* (cleaned up)
    H10     slot arithmetic: xSqllog + aSyscall write + 26-char SQL = 24 slots > 22
"""
import os, subprocess, sys
import common, exp_temp as ex

FAIL = []
def need(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        FAIL.append(msg)

TP = os.path.join(common.WORK, 'tprobe')
DB_SRC = os.path.join(common.WORK, 'tmpdb', 'src.db')
DB_BIG = os.path.join(common.WORK, 'tmpdb', 'big2.db')


def reset_dir(d):
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(d):
        os.remove(os.path.join(d, f))


def plain_dbs():
    import sqlite3
    os.makedirs(os.path.dirname(DB_SRC), exist_ok=True)
    for p in (DB_SRC, DB_BIG):
        if os.path.exists(p):
            os.remove(p)
    c = sqlite3.connect(DB_SRC)
    c.execute("CREATE TABLE n(x)")
    c.executemany("INSERT INTO n VALUES(?)", [(i,) for i in range(5)])
    c.commit(); c.close()
    c = sqlite3.connect(DB_BIG)
    c.execute("CREATE TABLE n(x, y)")
    c.executemany("INSERT INTO n VALUES(?,?)", [(i, 'A' * 200) for i in range(60000)])
    c.commit(); c.close()


def run_plain(tag, db, sql, preload='trace', crash=True, drop_tmpdir=False, logdir=None, tp=None):
    reset_dir(common.TMPD)
    trace = os.path.join(common.HERE, 'logs', 'plain_%s.trace' % tag)
    if os.path.exists(trace):
        os.remove(trace)
    env = dict(os.environ, TH_LOG=trace, TP_CRASH='1' if crash else '0')
    if not drop_tmpdir:
        env['TMPDIR'] = common.TMPD
    else:
        env.pop('TMPDIR', None)
    env['LD_PRELOAD'] = common.PRELOAD_TRACE if preload == 'trace' else common.PRELOAD_BLOCK
    p = subprocess.run([tp or TP, db, sql], capture_output=True, text=True, env=env, timeout=180)
    open(os.path.join(common.HERE, 'logs', 'plain_%s.out' % tag), 'w').write(p.stdout)
    open(os.path.join(common.HERE, 'logs', 'plain_%s.err' % tag), 'w').write(p.stderr)
    files = [(f, os.path.getsize(os.path.join(common.TMPD, f))) for f in sorted(os.listdir(common.TMPD))]
    tr = open(trace).read() if os.path.exists(trace) else ''
    return p, files, tr


def left_file(files):
    return os.path.join(common.TMPD, files[0][0]) if files else None


def main():
    plain_dbs()

    # ---------- plain (tprobe) ----------
    p, files, tr = run_plain('P1_temp_crash', DB_SRC, "CREATE TEMP TABLE t(a)", crash=True)
    need(p.returncode == 139 and files == [] and 'etilqs' not in tr,
         'P1 plain: CREATE TEMP TABLE t(a) (22 chars) + crash -> rc 139, no temp file')
    p, files, tr = run_plain('P2_temp_close', DB_SRC, "CREATE TEMP TABLE t(a)", crash=False)
    need(p.returncode == 0 and files == [] and 'etilqs' not in tr,
         'P2 plain: CREATE TEMP TABLE t(a) + close -> rc 0, no temp file')
    p, files, tr = run_plain('P3_attach_empty', DB_SRC, "ATTACH '' AS z", crash=True)
    need(p.returncode == 139 and files == [], "P3 plain: ATTACH '' AS z (14 chars) -> no temp file")
    p, files, tr = run_plain('P4_temp_ins1', DB_SRC, "CREATE TEMP TABLE t(a);INSERT INTO t VALUES(1)", crash=False)
    need(files == [] and 'etilqs' not in tr, 'P4 plain: TEMP table + 1 small row -> no temp file')
    p, files, tr = run_plain('P5_temp_100k', DB_SRC, "CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(100000))", crash=False)
    need(files == [] and 'etilqs' not in tr, 'P5 plain: TEMP table + 100 KB blob -> no temp file (cache 2 MB)')
    p, files, tr = run_plain('P6_order_small', DB_SRC, "SELECT*FROM n ORDER BY x", crash=False)
    need(files == [] and 'etilqs' not in tr, 'P6 plain: ORDER BY on 5-row table -> no temp file')

    p, files, tr = run_plain('P7_temp_3m_block_crash', DB_SRC,
                             "CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(3000000))",
                             preload='block', crash=True)
    ok = p.returncode == 139 and len(files) == 1 and files[0][0].startswith('etilqs_') and files[0][1] > 3000000
    need(ok, 'P7 plain: TEMP table 3 MB + unlink blocked + crash -> leftover %s' % (files,))
    if ok:
        import sqlite3
        f = left_file(files)
        hdr = open(f, 'rb').read(16)
        c = sqlite3.connect(f)
        objs = c.execute('SELECT type,name FROM sqlite_schema').fetchall()
        rows = c.execute('SELECT count(*),sum(length(a)) FROM t').fetchall()
        c.close()
        need(hdr == b'SQLite format 3\x00' and objs == [('table', 't')] and rows == [(1, 3000000)],
             'P7 plain: leftover is a valid SQLite DB with table t (1 row x 3000000 B) [%s %s %s]' % (hdr, objs, rows))
    p, files, tr = run_plain('P8_temp_3m_block_close', DB_SRC,
                             "CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(3000000))",
                             preload='block', crash=False)
    need(p.returncode == 0 and len(files) == 1,
         'P8 plain: same with graceful sqlite3_close -> file still there (Darwin branch: no unlink at close)')
    need('BLOCKED' in tr, 'P8 plain: LD_PRELOAD block_unlink logged the blocked unlink')

    p, files, tr = run_plain('P9_sort_trace', DB_BIG, "SELECT*FROM n ORDER BY x", crash=True)
    need(files == [] and 'etilqs_' in tr and 'unlink(' in tr and '= 0' in tr,
         'P9 plain: sorter spill on 12.9 MB table -> etilqs_ file opened then unlinked (rc 0), none left')
    p, files, tr = run_plain('P9_sort_block', DB_BIG, "SELECT*FROM n ORDER BY x", preload='block', crash=True)
    ok = p.returncode == 139 and len(files) == 1 and files[0][1] > 10_000_000
    need(ok, 'P9 plain: same + unlink blocked -> 12.5 MB leftover %s' % (files,))
    if ok:
        d = open(left_file(files), 'rb').read()
        need(d[:16] != b'SQLite format 3\x00' and d.count(b'A' * 50) > 1000,
             'P9 plain: leftover = sorter PMA records (not a SQLite DB, chosen A*200 payload: %d occurrences)' % d.count(b'A' * 50))

    # ---- P10: PRAGMA temp_store_directory ----
    lens = {s: len(s) for s in ["PRAGMA temp_store_directory", "PRAGMA temp_store_directory=''",
                                 "PRAGMA temp_store_directory='/'", "PRAGMA temp_store_directory='/tmp'",
                                 "PRAGMA temp_store=FILE", "PRAGMA temp_store=1", "CREATE TEMP TABLE t(a)",
                                 "SELECT*FROM b,c ORDER BY 1"]}
    need(lens["PRAGMA temp_store_directory=''"] == 30 and lens["PRAGMA temp_store_directory='/'"] == 31
         and lens["PRAGMA temp_store_directory='/tmp'"] == 34 and lens["PRAGMA temp_store_directory"] == 27
         and lens["PRAGMA temp_store=FILE"] == 22 and lens["SELECT*FROM b,c ORDER BY 1"] == 26,
         'P10 lengths: setter min 30 ("''"), "/"=31, "/tmp"=34, read-only=27, temp_store=FILE=22, sorter SQL=26')
    reset_dir(common.RDIR); reset_dir(common.TMPD)
    tr = os.path.join(common.HERE, 'logs', 'plain_P10_tsd.trace')
    if os.path.exists(tr):
        os.remove(tr)
    env = dict(os.environ, TH_LOG=tr, TMPDIR=common.TMPD, TP_CRASH='1', LD_PRELOAD=common.PRELOAD_TRACE)
    sql = "PRAGMA temp_store_directory='%s';CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(3000000))" % common.RDIR
    q = subprocess.run([TP, DB_SRC, sql], capture_output=True, text=True, env=env, timeout=120)
    trs = open(tr).read()
    need(q.returncode == 139 and ('%s/etilqs_' % common.RDIR) in trs and os.listdir(common.TMPD) == [],
         'P10 PRAGMA temp_store_directory=<dir> works: temp file created in <dir> (trace), TMPDIR unused')
    q = subprocess.run([TP, DB_SRC, "PRAGMA temp_store_directory=/tmp"], capture_output=True, text=True,
                       env=dict(env, TH_LOG=tr + '2', TP_CRASH='0'), timeout=60)
    need(q.returncode != 0 and 'syntax error' in q.stderr,
         'P10 bare value "PRAGMA temp_store_directory=/tmp" -> rc!=0 syntax error')
    q = subprocess.run([TP, DB_SRC, "PRAGMA temp_store_directory"], capture_output=True, text=True,
                       env=dict(env, TH_LOG=tr + '3', TP_CRASH='0'), timeout=60)
    need(q.returncode == 0 and 'rc=0' in q.stderr, 'P10 read "PRAGMA temp_store_directory" (27 chars) -> rc=0')
    q = subprocess.run([TP, DB_SRC, "PRAGMA temp_store=FILE"], capture_output=True, text=True,
                       env=dict(env, TH_LOG=tr + '4', TP_CRASH='0'), timeout=60)
    need(q.returncode == 0 and os.listdir(common.TMPD) == [], 'P10 "PRAGMA temp_store=FILE" (22 chars) -> rc=0, no file')

    # ---- P11: Apple compile option SQLITE_DEFAULT_CACHE_SIZE=128 (tprobe128) ----
    TP128 = os.path.join(common.WORK, 'tprobe128')
    import sqlite3
    for n in (1000, 1250):
        p = os.path.join(common.WORK, 'tmpdb', 'a%d.db' % n)
        if os.path.exists(p):
            os.remove(p)
        c = sqlite3.connect(p)
        c.execute("PRAGMA page_size=1024")
        c.execute("CREATE TABLE n(x, y)")
        c.executemany("INSERT INTO n VALUES(?,?)", [(i, 'A' * 200) for i in range(n)])
        c.commit(); c.close()
    p, files, tr = run_plain('P11_a1000', os.path.join(common.WORK, 'tmpdb', 'a1000.db'),
                             "SELECT*FROM n ORDER BY x", crash=False, tp=TP128)
    need(files == [] and 'etilqs' not in tr,
         'P11 cache=128 (Apple): sorter on 1000 rows x 200 B (page_size 1024, ~210 KB) -> no temp file')
    p, files, tr = run_plain('P11_a1250', os.path.join(common.WORK, 'tmpdb', 'a1250.db'),
                             "SELECT*FROM n ORDER BY x", crash=False, tp=TP128)
    need(files == [] and 'etilqs_' in tr,
         'P11 cache=128 (Apple): sorter on 1250 rows x 200 B (~262 KB > 256 000 B = 250 x 1024) -> temp file created')
    p, files, tr = run_plain('P11_z100k', DB_SRC, "CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(100000))",
                             crash=False, tp=TP128)
    need(files == [] and 'etilqs' not in tr, 'P11 cache=128 (Apple): TEMP table 100 KB -> no temp file')
    p, files, tr = run_plain('P11_z500k', DB_SRC, "CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(500000))",
                             crash=False, tp=TP128)
    need(files == [] and 'etilqs_' in tr,
         'P11 cache=128 (Apple): TEMP table 500 KB -> temp file created (cache 128 x 4096 = 512 KiB)')

    # ---------- harness (sim_temp, 901-byte payload) ----------
    r = ex.run_harn('h1', "SELECT 1", xsqllog=True, quiet=True)
    need(r['exit'] == 139 and r['slots'] == 18 and 'NBSQL_SUMMARY(segv) hits=1 ' in r['err'] and r['files'] == [],
         'H1 harness: SELECT 1 + xSqllog -> 18 slots, 1 hook')
    r = ex.run_harn('h2', "CREATE TEMP TABLE t(a)", xsqllog=True, quiet=True)
    need(r['exit'] == 139 and r['slots'] == 21 and 'hits=1 ' in r['err'] and 'NBTEMP_TEMPNAME' not in r['err']
         and r['files'] == [],
         'H2 harness: CREATE TEMP TABLE t(a) (22 chars) + xSqllog -> 21 slots, 1 hook, NO temp file')
    r = ex.run_harn('h4', "INSERT INTO t VALUES(1)", xsqllog=True, quiet=True)
    need(r['exit'] == 139 and r['slots'] == 21 and 'hits=0 ' in r['err'] and r['files'] == [],
         'H4 harness: INSERT INTO t VALUES(1) without table -> 21 slots, 0 hook')
    pa = common.probe()
    r = ex.run_harn('h3', "CREATE TEMP TABLE t(a)", asys=(pa['asys_unlink_slot'], pa['ret_nonzero']), quiet=True)
    want = 'NBTEMP_ASYS_AT_SEGV unlink_pcurrent=0x%x' % pa['ret_nonzero']
    need(r['exit'] == 139 and r['slots'] == 19 and want in r['err'] and r['files'] == [],
         'H3 harness: payload 2 SetCookie -> aSyscall[16].pCurrent = nb_ret_nonzero at SEGV (19 slots)')

    r = ex.run_harn('h5', "SELECT*FROM b,c ORDER BY 1", xsqllog=True,
                    bigrows=[(i, 'A' * 200) for i in range(150)], quiet=True)
    need(r['exit'] == 139 and r['slots'] == 22 and 'hits=1 ' in r['err'] and 'NBTEMP_TEMPNAME' in r['err']
         and 'NBTEMP_OPEN_UNLINK_RC 0' in r['err'] and r['files'] == [],
         'H5 harness: SELECT*FROM b,c ORDER BY 1 + xSqllog (22 slots): hook 1, temp file created, unlink rc 0 -> none left')
    no = 'NBTEMP_OPEN_UNLINK_RC 4096'
    r = ex.run_harn('h6', "SELECT*FROM b,c ORDER BY 1",
                    asys=(pa['asys_unlink_slot'], pa['ret_nonzero']),
                    bigrows=[(i, 'A' * 200) for i in range(150)], quiet=True)
    ok = (r['exit'] == 139 and r['slots'] == 20 and no in r['err'] and len(r['files']) == 1
          and r['files'][0][0].startswith('etilqs_') and r['files'][0][1] > 2_000_000)
    need(ok, 'H6 harness: payload writes aSyscall[16] then sorter SQL (20 slots): unlink rc 4096 -> leftover %s' % (r['files'],))
    if ok:
        hdr = open(os.path.join(common.TMPD, r['files'][0][0]), 'rb').read(8)
        need(hdr != b'SQLite format', 'H6 harness: leftover is sorter data, not a SQLite DB (hdr=%s)' % hdr.hex())
    r = ex.run_harn('h7', "SELECT*FROM b,c ORDER BY 1", xsqllog=True, asys_env=True,
                    bigrows=[(i, 'A' * 200) for i in range(150)], quiet=True)
    ok = (r['exit'] == 139 and r['slots'] == 22 and 'hits=1 ' in r['err'] and no in r['err']
          and len(r['files']) == 1)
    need(ok, 'H7 harness: xSqllog + hijack set at startup (22 slots): hook 1 + unlink rc 4096 -> leftover %s' % (r['files'],))

    names = []
    okn = 0
    for k in range(5):
        r = ex.run_harn('r%d' % k, "SELECT*FROM b,c ORDER BY 1",
                        asys=(pa['asys_unlink_slot'], pa['ret_nonzero']),
                        bigrows=[(i, 'A' * 200) for i in range(150)], quiet=True)
        if r['exit'] == 139 and len(r['files']) == 1 and no in r['err']:
            okn += 1
            names.append(r['files'][0][0])
    need(okn == 5 and len(set(names)) == 5,
         'H8 harness: 5/5 independent runs leave an etilqs_* file, 5 distinct random names (%s)' % (names,))

    # H9: TMPDIR unset -> /var/tmp
    r = ex.run_harn('h9', "SELECT*FROM b,c ORDER BY 1",
                    asys=(pa['asys_unlink_slot'], pa['ret_nonzero']),
                    bigrows=[(i, 'A' * 200) for i in range(150)], quiet=True, no_tmpdir=True)
    import re
    m = re.search(r'NBTEMP_TEMPNAME (/var/tmp/etilqs_[0-9a-f]+)', r['err'])
    ok = r['exit'] == 139 and no in r['err'] and m is not None and os.path.exists(m.group(1))
    need(ok, 'H9 harness: TMPDIR unset -> temp file in /var/tmp (leftover %s)' % (m.group(1) if m else None))
    if m and os.path.exists(m.group(1)):
        os.remove(m.group(1))   # cleanup of the lab artifact in /var/tmp

    # H10: slot arithmetic
    pay, nslots, n4 = ex.make_payload(pa['xlog'], pa['target'], 0x1122334455667788,
                                      "SELECT*FROM b,c ORDER BY 1",
                                      asys=(pa['asys_unlink_slot'], pa['ret_nonzero']), buf=pa['sql_text'])
    need(nslots == 24 and n4 == 7,
         'H10 slots: xSqllog(4) + aSyscall write(2) + 26-char SQL(7) = 24 slots > 22 (cannot combine in one payload)')

    print()
    if FAIL:
        print('FAILURES: %d' % len(FAIL))
        for f in FAIL:
            print('  -', f)
        return 1
    print('ALL CHECKS PASSED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
