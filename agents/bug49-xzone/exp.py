#!/usr/bin/env python3
"""exp.py - bug49-xzone experiments (lab only: SQLite 3.54.0 + XZone sim).

Usage:
  exp.py sweep [N ...]          VACUUM-smuggled PoC, default query, N sweep
  exp.py case <name> <N1> [options]
        --n2 N2                 second doclist length (default N1)
        --nrows K               helper table n with K rows + CROSS JOIN query
        --query SQL             smuggled schema SQL (default gen_vac.DEF_QUERY)
        --fts fts3|fts4         FTS table type (default fts4)
        --env KEY=VAL           extra env for sim49 (repeatable)
        --keep                  keep the DB files (default: kept anyway)
  exp.py plain <N> []           plain MATCH on a fresh READONLY connection is
                                not used here (VACUUM-smuggled path is the
                                target); kept for completeness via --query.

Outputs: raw sim49 logs in logs/<name>.err / .out ; one summary line per case.
WORK env (default /tmp/bug49-xzone) holds the binaries and cases/.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))
import gen_vac  # noqa: E402

WORK = os.environ.get("WORK", "/tmp/bug49-xzone")
CLI = os.path.join(WORK, "sqlite3_354")
SIM = os.path.join(WORK, "sim49")
CASES = os.path.join(WORK, "cases")
LOGS = os.path.join(HERE, "logs")


def parse_kv(line):
    d = {}
    for m in re.finditer(r"(\w+)=([^\s]+)", line):
        d[m.group(1)] = m.group(2)
    return d


def summarize(name, err):
    """Return a compact summary of the first NBWRITE colcopy of the run."""
    lines = err.splitlines()
    col = None
    live = None
    after = None
    for i, l in enumerate(lines):
        if l.startswith("NBWRITE tag=colcopy") and col is None:
            col = parse_kv(l)
            for l2 in lines[i + 1:i + 3]:
                if l2.startswith("NBWRITE chunk_live"):
                    live = l2
                if l2.startswith("NBWRITE after_blocks"):
                    after = l2
            break
    out = {"name": name, "rc_lines": 0}
    if col:
        out.update({
            "req": col.get("req"), "block": col.get("block"),
            "zone": col.get("zone"), "chunk": col.get("chunk"),
            "bidx": col.get("bidx"), "off": col.get("off"),
            "len": col.get("len"), "end": col.get("end"),
            "end_minus_req": col.get("end_minus_req"),
            "beyond_block": col.get("beyond_block"),
            "owner_tag": col.get("owner_tag"),
        })
    out["live"] = live
    out["after"] = after
    return out


def fmt(s):
    if "req" not in s:
        return "%-22s NO NBWRITE (%d lines)" % (s["name"], s["rc_lines"])
    return ("%-22s req=%s block=%s %s chunk=%s bidx=%s off=%s len=%s end=%s "
            "end-req=%s beyond_block=%s | %s") % (
        s["name"], s["req"], s["block"], s["zone"], s["chunk"], s["bidx"],
        s["off"], s["len"], s["end"], s["end_minus_req"], s["beyond_block"],
        s["after"] or s["live"])


def build_case(name, n1, n2=None, query=None, nrows=0, fts="fts4", n3=None):
    os.makedirs(CASES, exist_ok=True)
    db = os.path.join(CASES, name + ".db")
    if os.path.exists(db):
        os.remove(db)
    kw = dict(n1=n1, n2=n2, nrows=nrows, fts=fts, n3=n3)
    if query is not None:
        kw["query"] = query
    sql = gen_vac.make_sql(**kw)
    open(os.path.join(CASES, name + ".sql"), "w").write(sql)
    p = subprocess.run([CLI, db], input=sql, text=True, capture_output=True)
    if p.returncode != 0:
        raise SystemExit("build %s failed rc=%d: %s" % (name, p.returncode, p.stderr[-400:]))
    return db


def run_case(db, name="run", env_extra=None):
    os.makedirs(LOGS, exist_ok=True)
    outdb = os.path.join(CASES, name + "_out.db")
    for f in (outdb, outdb + "-journal"):
        if os.path.exists(f):
            os.remove(f)
    env = dict(os.environ, NB_TRACE="1")
    if env_extra:
        env.update(env_extra)
    p = subprocess.run([SIM, "run", db, outdb], capture_output=True, text=True, env=env)
    open(os.path.join(LOGS, name + ".err"), "w").write(p.stderr)
    open(os.path.join(LOGS, name + ".out"), "w").write(p.stdout)
    return p


def case(name, n1, n2=None, query=None, nrows=0, fts="fts4", env_extra=None, n3=None):
    db = build_case(name, n1, n2=n2, query=query, nrows=nrows, fts=fts, n3=n3)
    p = run_case(db, name=name, env_extra=env_extra)
    s = summarize(name, p.stderr)
    s["rc_lines"] = len(p.stderr.splitlines())
    s["sim_rc"] = p.returncode
    s["stdout"] = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
    print(fmt(s))
    print("   sim rc=%d | %s" % (p.returncode, s["stdout"]))
    return s, p


def plain(name, n1, n2=None, n3=None, q=None):
    """Plain READONLY MATCH on an FTS4 table with the forged root (no VACUUM)."""
    os.makedirs(CASES, exist_ok=True)
    db = os.path.join(CASES, name + ".db")
    if os.path.exists(db):
        os.remove(db)
    sql = gen_vac.make_sql(n1=n1, n2=n2, n3=n3, plain=True)
    open(os.path.join(CASES, name + ".sql"), "w").write(sql)
    p = subprocess.run([CLI, db], input=sql, text=True, capture_output=True)
    if p.returncode != 0:
        raise SystemExit("build %s failed: %s" % (name, p.stderr[-300:]))
    if q is None:
        q = "SELECT rowid FROM t2 WHERE t2 MATCH 'aa* NEAR bb*'"
    env = dict(os.environ, NB_TRACE="1")
    p = subprocess.run([SIM, "match", db, q], capture_output=True, text=True, env=env)
    open(os.path.join(LOGS, name + ".err"), "w").write(p.stderr)
    open(os.path.join(LOGS, name + ".out"), "w").write(p.stdout)
    s = summarize(name, p.stderr)
    s["rc_lines"] = len(p.stderr.splitlines())
    print(fmt(s))
    print("   sim rc=%d | %s" % (p.returncode, p.stdout.strip()))
    return s, p


def sweep(ns):
    for n in ns:
        case("vac_N%d" % n, n)
        if len(ns) > 3:
            pass


def main():
    a = sys.argv[1:]
    if not a:
        raise SystemExit(__doc__)
    if a[0] == "sweep":
        ns = [int(x) for x in a[1:]] or [300, 1000, 4000, 8000, 16000, 60000]
        sweep(ns)
        return
    if a[0] == "plain":
        name = a[1]
        n1 = int(a[2])
        n2 = int(a[3]) if len(a) > 3 else None
        plain(name, n1, n2=n2)
        return
    if a[0] == "case":
        name = a[1]
        n1 = int(a[2])
        kw = dict(n2=None, query=None, nrows=0, fts="fts4", env_extra={}, n3=None)
        i = 3
        while i < len(a):
            k = a[i]
            if k == "--n2":
                kw["n2"] = int(a[i + 1]); i += 2
            elif k == "--n3":
                kw["n3"] = int(a[i + 1]); i += 2
            elif k == "--nrows":
                kw["nrows"] = int(a[i + 1]); i += 2
            elif k == "--query":
                kw["query"] = a[i + 1]; i += 2
            elif k == "--fts":
                kw["fts"] = a[i + 1]; i += 2
            elif k == "--env":
                kk, vv = a[i + 1].split("=", 1)
                kw["env_extra"][kk] = vv; i += 2
            else:
                raise SystemExit("unknown arg " + k)
        case(name, n1, **kw)
        return
    raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
