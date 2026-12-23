# tests — validation

Two kinds of validation live here.

## 1. Local tests (run on Linux, reproducible today)

| Script | What it checks | Requirements |
| --- | --- | --- |
| [`run_local_smuggling.sh`](run_local_smuggling.sh) | Replays the SQLite lab: (1) a `SELECT 42` smuggled through `sqlite_schema` is executed by `VACUUM main INTO` on a fresh `READONLY` connection; (2) the FTS5 chain (CVE-2026-154739) triggers a heap-buffer-overflow read under AddressSanitizer, reached through `VACUUM INTO`; (3) the same run without ASan returns 0 silently. | `gcc`, `curl`, `unzip` (or a pre-downloaded SQLite 3.54.0 amalgamation in `AMAL`). |

```sh
sh tests/run_local_smuggling.sh
```

The script downloads `sqlite-amalgamation-3540000.zip` from sqlite.org into `/tmp/nobreak` when
`AMAL` is not set, builds `src/probe/vacuum_probe.c` and calls `lab/sqlite/run_tests.sh`. The
expected ASan line is `heap-buffer-overflow` / `READ of size 1` in `sqlite3Fts5GetVarint32` via
`fts5ExprNearIsMatch`, `execSql` and `sqlite3RunVacuum`.

The exit status is that of `lab/sqlite/run_tests.sh` (the ASan run itself is expected to report
an error; the test harness does not fail on it).

## 2. On-device test protocols

These are **not** automated tests. They are protocols for the owner of the iPhone 13 Pro; read
the risks in each file and get agreement before running anything.

| File | Purpose |
| --- | --- |
| [`lab/tests/README.md`](../lab/tests/README.md) | Index and safety rules |
| [`lab/tests/test-hotdog-library.md`](../lab/tests/test-hotdog-library.md) | Try to reach `/private/var/mobile/Library` with hotd0g (`fid=` path) |
| [`lab/tests/test-smuggle-27.3.md`](../lab/tests/test-smuggle-27.3.md) | Benign SQL smuggling check through a local backup (no payload, no privilege gain) |
| [`lab/tests/patch-hotd0g.md`](../lab/tests/patch-hotd0g.md) | How `hotd0g-write-db.patch` works (lets hotd0g write the benign DB) |

Status (23 Dec 2026): **Test B ran on the iPhone 13 Pro (iOS 27.3) and succeeded.** During an
encrypted local backup made on Windows, the backup agent compacted `Documents/benign_smuggle.db`
and ran the hidden SQL; `inspect_backup.py` (with the backup password) returned
`VERDICT: EXECUTED` / `OVERALL: SUCCESS`. Test A (`fid=` on `Library`) returned
`NSPOSIXErrorDomain 1` (Target Path value to confirm). Details: `lab/tests/test-smuggle-27.3.md`
§ 7.1.

## 3. Static/binary checks already performed

The binary analyses (kernel 27.3 vs 27.3.1, backupd/MobileBackup 27.3 vs 27.3.1, CoreTrust/AMFI
27.3 vs 27.4b1, SQLite options) are documented with their scripts and outputs in `lab/` and
`agents/`. They are analyses, not executable tests.

## Tests automatisés (ajout IA 3, 2026-12-22)

| Test | Où | Statut |
|---|---|---|
| `pytest tests/test_audit_codesign.py` — 11 cas (règles iOS 26+ : MAIN_BINARY, ALLOW_UNSIGNED, CD 0x20400, adhoc, DER…) | fixtures Mach-O synthétiques | ✅ **11/11 passent** (Python 3.13 + pytest) |
| Validation croisée auditeur × ldid réel | `ldid -S` construit en local (libplist user-space) | ✅ sortie ldid conforme (0x20400, 0x1/0x11) ; NO-CMS attendu en intermédiaire |

Rejouer : `python3 -m pytest tests/test_audit_codesign.py -v`
Auditer un binaire : `python3 lab/scripts/audit_codesign.py <mach-o>` (exit 1 = FAIL)
