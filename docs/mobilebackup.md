# MobileBackup and CVE-2026-145459

Status: **binary diff, execution profile and Linux lab proof done; no exploit, no on-device test.**
This is a bonus track (signature/privilege route), not the main jailbreak goal.

## 1. What Apple fixed in iOS 27.3.1

Apple security note for iOS 27.3.1 (24C101, 21 Dec 2026), entry **MobileBackup, CVE-2026-145459**:

- "Processing a maliciously crafted SQLite database may lead to arbitrary code execution."
- Fixed "by restricting folders where SQLite databases are processed during backup".
- "Apple is aware of a report that this issue may have been exploited in an extremely
  sophisticated attack against specific targeted individuals on versions of iOS before iOS
  27.3."
- Credits: Maddie Stone (OpenAI) and Bill Marczak (Citizen Lab).
- The CVE record lists iOS 27.3.1 as the fixed version, so **iOS 27.3 is affected**. CVSS 7.0 and
  CWE-89 come from CISA-ADP, not from Apple. No public PoC or write-up was found as of 22 Dec 2026.

## 2. Binary diff (iPhone14,2, 27.3 24C69 vs 27.3.1 24C101)

| Binary | Result |
| --- | --- |
| `libsqlite3.dylib` | Byte-identical (SHA-256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, SQLite 3.54.0) |
| `MobileBackup.framework` | `__text` identical (metadata only, 45 bytes) |
| `backupd` | `__text` +1,128 bytes |
| `BackupAgent2` | 1,144,352 bytes (27.3.1); embeds its own copies of `MBDriveBackupEngine`, `MBFileScanner`, `MBSQLiteFileHandle` and imports `_sqlite3_db_copy_compact`; contains the new paths and flag too |

The 27.3.1 `backupd` adds `_MBShouldCompactFileAtRelativePath` (0x1001677f4) and a constant
dictionary (0x1003a5490):

```text
HomeDomain  -> Library/MessagesMetaData
MediaDomain -> Library/SMS/Attachments, Library/SMS/Parts, Library/SMS/StickerCache, Library/SMS/Recents
```

If the domain and relative path match a prefix, the helper returns 0 and the SQLite file is
backed up directly without compaction — unless the feature flag `MobileBackup` /
`CompactMediaAttachments` is on. Unknown domains return 1 (processed). Exactly four call sites of
the filter exist in 27.3.1: `0x100091128` (`-[MBCKFile isSQLiteFile]`), `0x1000fed4c`
(`MBUploadAssets`), `0x100152d8c` (`-[MBFileScanner _foundFile:snapshotPath:context:stats:]`) and
`0x1001ce660` (`-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]`). The domains are
rooted at `/var/mobile` in `Domains.plist`.

Meaning: 27.3.1 does not fix SQLite; it removes five paths (Messages metadata and SMS
attachments) from compaction. Every other folder is still processed by the same code, and on
27.3 (our target) these five paths are processed as well.

## 3. Execution context (27.3)

- `com.apple.backupd` → `MobileBackup.framework/backupd`, no `UserName` key → **root**; Mach
  services `com.apple.backupd` and `com.apple.backupd.installcoordination`.
- `com.apple.mobilebackup2` → `/usr/libexec/BackupAgent2 --lockdown --oneshot -v`, **root**; Mach
  service `com.apple.lockdown.mobilebackup2` (local backup through lockdownd).
- Sandbox profile `MobileBackup` is `(allow default)` with a few targeted denials.
- `backupd` entitlements (106 keys) include `rootless.install`, `InstallCoordination.allowed`,
  `mobileinstall.allowedSPI` (`CopySafeHarbors`, `Install`, `InstallForLaunchServices`, `Lookup`,
  `Uninstall`, `UninstallForLaunchServices`, `CreateSerializedPlaceholder`,
  `ProcessRestoredContainer`, `RegisterSafeHarbor`, `RemoveSafeHarbor`), an absolute-path
  read-write exception on `/var/`, `MobileContainerManager.allowed`, `canmaplsdatabase`,
  `keychain-backup-client`, `keystore.devicebackup`, CloudKit and lockdown access.
- `BackupAgent2` (62 keys) has no `/var/` exception and no `InstallCoordination.allowed`, but it
  has `mobileinstall.allowedSPI` (including `Archive` and `RemoveArchive`),
  `backupd-connection-initiate` and `allow-obliterate-device`.
- Neither binary has `platform-application`, `no-sandbox`, `get-task-allow`,
  `dynamic-codesigning`, `cs.debugger`, `task_for_pid-allow` or `persona-mgmt`.
- No AMFI/CoreTrust bypass follows directly from these entitlements; root in `backupd` is not
  TrollStore. Full dumps: `lab/backupd/env/RAPPORT.md`, `lab/backupd/prof/RAPPORT.md`.

## 4. The SQLite compaction path

`+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` (backupd 27.3: 0x1001679d0):

1. Checks the file: regular file (`fgetattrlist`, `VREG`), not dataless, 16-byte magic
   `SQLite format 3\0` read with `pread`, path ≤ 1008 bytes. The file extension is not tested.
2. Opens the source with `sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL)`.
3. Calls `_sqlite3_db_copy_compact(zTo, db, 0)` (libsqlite3 0x19e820edc), which runs
   `VACUUM "main" INTO '<zTo>'` (libsqlite3 `sqlite3RunVacuum` 0x19e84b738, `execSql` 0x19e854890).

`compactSQLiteDatabaseAtPath` has four call sites in 27.3, all in the backup flow.

## 5. Linux lab results (SQLite 3.54.0, same version as iOS 27.3)

### 5.1 SQL smuggling through `VACUUM INTO` — proven

`execSql()` executes `sqlite_schema.sql` texts of type `table` then `index` when they start with
`CRE` or `INS`. Trick:

- a VIEW named `pwn` exists in `main`;
- a forged row `type='table'`, `name=tbl_name='pwn'`, valid `rootpage`,
  `sql='CREATE TABLE IF NOT EXISTS pwn AS <SELECT>'`.

On a fresh connection the schema loader accepts the row and never compiles the `SELECT` (the view
already exists, `IF NOT EXISTS`). During `VACUUM main INTO`, the destination database has no view,
so SQLite creates the table and runs the attacker's `SELECT`. Proven with `SELECT 42 AS v`:
the compacted output contains table `pwn(v)` = 42. No `writable_schema` is used. Files:
`lab/sqlite/README.md`, `lab/sqlite/results/gen_select_transcript.txt`, harness
`src/probe/vacuum_probe.c`.

### 5.2 FTS5 chain (CVE-2026-154739) through `VACUUM INTO` — ASan only

A table `ft` using FTS5 with `pgsz=65536` and two rows (public reproducer, SQLite forum,
16 Dec 2026) plus a smuggled
`CREATE TABLE IF NOT EXISTS pwn AS SELECT rowid FROM ft('NEAR(aa aa, 2147483600)') LIMIT 1`
gives, on a fresh READONLY connection:

```text
==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size 1
  #0 sqlite3Fts5GetVarint32
  #1 fts5ExprNearIsMatch
  #2 execSql
  #3 sqlite3RunVacuum
```

Without ASan the `VACUUM` returns 0 (silent corruption). Source buffer is 64 bytes; over-read is
1–8 bytes; over-write is 1–10 bytes (normal path ≤ 4, rare `iVal==1` case ≤ 10). On iOS libmalloc
rounds a 72-byte allocation to the 80-byte quantum: the 8 bytes of slack absorb the usual
overflow, so no neighbouring object is reached. This is a real bug but not yet a usable
exploit primitive. Report: `lab/exploit/fts5/RAPPORT.md`.

### 5.3 Apple `libsqlite3` 3.54.0 specifics

- 69 compile options, including FTS3/4/5, `SQLITE_ENABLE_FTS3_TOKENIZER`, RTREE, DBSTAT,
  BYTECODE, SESSION, SNAPSHOT, PREUPDATE_HOOK, CARRAY, PERCENTILE, MATH_FUNCTIONS, NORMALIZE,
  STMT_SCANSTATUS, UNKNOWN_SQL_FUNCTION, `OMIT_LOAD_EXTENSION`, `SYSTEM_MALLOC`, `DQS=3`,
  `MAX_PAGE_SIZE=65536`, `MAX_EXPR_DEPTH=1000`, `MAX_ATTACHED=10`; no `load_extension`, `eval`,
  `writefile`, `readfile` or `sqlite_dbpage`.
- `fts3_tokenizer` works with 1 and 2 arguments in the lab build (flag `SQLITE_Fts3Tokenizer`
  0x00400000); one argument leaks a `libsqlite3` pointer, two arguments register an arbitrary
  pointer and give a local SIGSEGV with `0x4141…`, but `xCreate` is invoked through `blraaz`
  (PAC key IA), so a forged pointer is rejected. Only reuse of signed pointers (JOP) is
  conceivable. **In BackupAgent2 on the device the flag is off** (Test C1, iPhone 13 Pro 27.3,
  24 Dec 2026: `hex(fts3_tokenizer('simple'))` returned `''`, i.e. NULL, while the injected
  `CREATE TABLE pwn AS SELECT …` did run during the backup's `VACUUM`). The 27.3 `libsqlite3`
  `openDatabase` adds a gate after the default flags: config word at `0x1edec23c4` (bits
  0x80/0x100) and a check on `com.apple.private.sqlite.defensive`, either of which can clear
  `SQLITE_Fts3Tokenizer`. So the 1-argument leak is **not available** through the local backup;
  the "set by default, `backupd` does not disable it" assumption was not verified on device.
  Details: `agents/test-c/protocole.md` §9.1.
- CVE-2026-152923 (FTS5 UAF read, Qi Qin / depthfirst) reproduced under ASan: read/crash, not a
  write primitive. CVE-2026-156329 (VACUUM recursion) is not reachable through a fresh
  connection; CVE-2026-156335 is absent (`ENABLE_HIDDEN_COLUMNS` not compiled in).
- Report: `lab/sqlite-prim/RAPPORT.md`, `lab/exploit/apple/RAPPORT.md`.

## 6. What is still missing

1. A reliable **arm64e** exploitation primitive on SQLite 3.54.0 (ASLR, PAC, heap grooming). The
   FTS5 overflow alone is too small on iOS; a stronger bug reachable from a smuggled `SELECT`
   would help. The historical Check Point 2019 talk ("SELECT code_execution FROM * USING
   SQLite") is an analogy, not proof of how CVE-2026-145459 was exploited.
2. ~~Confirmation on the iPhone that the compacted copy behaves as in the lab~~ — **confirmed on
   device 23 Dec 2026**: during an encrypted local backup on the iPhone 13 Pro (iOS 27.3), the
   backed-up copy was compacted and contained `pwn(v)` with `42` (`VERDICT: EXECUTED`). Still
   missing: an arm64e memory primitive and code execution. See `lab/tests/test-smuggle-27.3.md`
   § 7.1.
3. A way to trigger the backup: **local backup works** (tested 23 Dec 2026, encrypted, on
   Windows); the iCloud path and a silent/automatic trigger remain untested.
4. Turning root in `backupd` into something persistent: the entitlements do not bypass AMFI /
   CoreTrust and do not touch SSV or launchd. This remains an open research question.

## 7. On-device benign test (succeeded 23 Dec 2026)

[`lab/tests/test-smuggle-27.3.md`](../lab/tests/test-smuggle-27.3.md) describes how to place a
benign database (`lab/tests/benign_smuggle.db`, only `SELECT 42`) in a backed-up folder, run a
local backup, and inspect the result with `lab/tests/inspect_backup.py`. The test **ran on the
iPhone 13 Pro on 23 Dec 2026** (encrypted local backup on Windows + `inspect_backup.py` with
the backup password): `VERDICT: EXECUTED`, `OVERALL: SUCCESS`. Report and output:
`lab/tests/test-smuggle-27.3.md` § 7.1. Related: `lab/tests/README.md`,
`lab/tests/patch-hotd0g.md`.
