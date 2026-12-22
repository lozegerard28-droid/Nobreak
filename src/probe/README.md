# vacuum_probe — SQLite `VACUUM` probe

Instrument used to prove the SQLite side of [CVE-2026-145459](../../docs/mobilebackup.md): a
database opened `READONLY`, without `writable_schema`, can make `VACUUM main INTO` execute a
`SELECT` smuggled through `sqlite_schema`.

It compiles the SQLite 3.54.0 amalgamation (the version of `libsqlite3.dylib` on iOS 27.3 and
27.3.1) with the options listed in the `Makefile`.

## Build

```sh
# downloads the amalgamation to /tmp/nobreak if missing, then builds and runs the tests
sh tests/run_local_smuggling.sh

# or manually
make -C src/probe AMAL=/tmp/nobreak/sqlite-amalgamation-3540000
make -C src/probe AMAL=/tmp/nobreak/sqlite-amalgamation-3540000 asan
```

## Modes

```text
vacuum_probe gen-basic  <db>                     fake schema row "CREATE TABLE pwn(q)"
vacuum_probe gen-select <db>                     benign smuggling DB: view + forged schema row
vacuum_probe gen-fts5   <db>                     FTS5 table (CVE-2026-154739 data) + NEAR query smuggling
vacuum_probe run        <db> <out> [--writable]  open READONLY, then VACUUM main INTO <out>
vacuum_probe query      <db> <sql>               open fresh and run <sql>
vacuum_probe dump       <db>                     print sqlite_schema rows
```

Example (benign proof):

```sh
./vacuum_probe gen-select /tmp/t.db
./vacuum_probe run /tmp/t.db /tmp/t_out.db
./vacuum_probe dump /tmp/t_out.db        # shows pwn(v) = 42 in the compacted copy
```

`--writable` opens with `writable_schema`; it is not needed for the proof and is kept only for
comparison tests.

Expected results, negative tests and ASan excerpts: [`lab/sqlite/README.md`](../../lab/sqlite/README.md)
and [`lab/sqlite/results/`](../../lab/sqlite/results/).

**Scope.** This is a Linux instrument. It does not exploit iOS: there is no arm64e payload, no
heap grooming and no PAC handling. See [`docs/state-of-play.md`](../../docs/state-of-play.md).
