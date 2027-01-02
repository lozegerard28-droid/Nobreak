# Nobreak — State of Play (2026-12-28)

**Status: research phase.** Nobreak is a jailbreak-first project. The main goal is the most
complete jailbreak possible on iOS 27.3 (iPhone 13 Pro, A15). A TrollStore-like permanent
installer is a bonus, not the main task. Today there is **no working jailbreak for 27.3, no
signature bypass and no Nobreak installer**.

This page separates facts (reproduced or observed), hypotheses (unverified leads) and tracks that
were ruled out. Details and commands are in the linked files.

---

## 1. Target and test bench

| Item | Value |
| --- | --- |
| Primary target | iPhone 13 Pro (iPhone14,2), A15, **iOS 27.3 (24C69)** — stay on 27.3 |
| Secondary bench | iPhone 11 (A13), iOS 27.0, occasional |
| iPhone 7 (A10) | Already covered by existing tools (Dopamine 3 / palera1n); not a Nobreak target |
| Environment | No Mac; Linux + xtool-beta 2.0.0-beta.5 + free secondary Apple ID; Windows for backup/sideload |
| Rule | No update to 27.3.1 or 27.4 beta on the test 13 Pro; backups before any risky manipulation |

---

## 2. Established facts

### 2.1 On-device observation (13 Pro, 27.3 24C69; 22 and 23 Dec 2026)

hotd0g (lostfnm) obtains userland access through `VoiceShortcuts.xpc`:

- `uid=501` (mobile), no root.
- `/private/var/mobile/Containers/Data/Application`: `read-write` token, `W_OK=true`, **447 entries
  listed** (nothing written during the tests).
- `/private/var/mobile/Media`: `read-write` token, `W_OK=true`, **24 entries listed**; a read of
  `com.apple.itunes.lock_sync` returned 0 bytes (23 Dec run).
- `/private/var/mobile/Library/Mobile Documents`: **read** token after a bookmark
  (`FPSandboxingURLWrapper`), **75 entries listed**.
- `fid=` inode access depends on the **Target Path** field:
  - target `/private/var/mobile/Media` (default): refused (`NSPOSIXErrorDomain 1`, EPERM), both on
    22 Dec and in the 23 Dec "/Media" run;
  - target `/private/var/mobile/Library`: on 23 Dec 2026, `[fid=] ok=true
    resolved=/private/var/mobile/Library token=read-write`, `W_OK=true`, **209 entries listed**.
    A direct read of `Library/AppleMediaServices` failed with `errno=1` (EPERM), so the token does
    not mean every child is readable/writable. The earlier 23 Dec refusal was the default Media
    target; the Target Path question is answered: `/private/var/mobile/Library`.
- Inode sweep: 22 Dec run 1,200,000 attempted, 36,614 resolved, 3,261 hidden, 4.61 s, map of
  73,200 paths; 23 Dec `/Library` run 1,200,000 attempted, 9,819 resolved, 3,261 hidden, 3.32 s,
  map of 19,610 paths (Media category absent because Target Path was Library). User `Library`
  paths: 3,851 total, 2,518 hidden.
- **Write tests (2026-12-24, C1 build with `testc_leak.db`, 28 672 o)**: Media target:
  `test db@target: write ok=true errno=0 bytes=28672`, `/private/var/mobile/Media/testc_leak.db`,
  `exists=true size=28672 writable=true`. Library target: first attempt before the grant
  `write ok=false errno=1`; after `[fid=] ok=true resolved=/private/var/mobile/Library
  token=read-write`, `test db@target: write ok=true errno=0 bytes=28672`,
  `/private/var/mobile/Library/testc_leak.db`, `exists=true size=28672 writable=true` — **the app
  (uid 501) wrote a file inside `/private/var/mobile/Library`**. `read AppleMediaServices` still
  failed `errno=1`; 209 entries listed. Copies left to clean: Media and Library `testc_leak.db`.
- **In-app VACUUM oracle, 24 Dec 2026 (two device logs)**: (1) old v3 build `7140606`: in-place
  `VACUUM;` ran (`rc=0`) but the read-back failed (`malformed database schema (pwn) - table pwn
  already exists`), then `VACUUM rc=11 database disk image is malformed` on every later pass —
  the Documents copy was damaged. (2) Corrected build (READONLY + `VACUUM main INTO`, **Copy log**,
  single-pass Swift): `test vac: open ok=true rc=0 err=-`, `VACUUM rc=0 err=-`, but the **same**
  read-back error on the output copy (Documents, Media, Library). **Cause found**: iOS 27.3
  `libsqlite3.dylib` (3.54.0 `aapl`) runs app connections in **defensive** mode by default
  (Darwin policy for recent SDKs); since SQLite 3.44 `PRAGMA writable_schema=ON` is silently
  ignored on such a connection, so the VACUUM output schema (table `pwn` + view `pwn`) cannot be
  read. Reproduced in the lab (SQLite 3.54.0 C witness with `SQLITE_DBCONFIG_DEFENSIVE=1`:
  identical error lines; with `sqlite3_db_config(db, 1010, 0)` + PRAGMA, or
  `sqlite3_db_config(db, 1011, 1)` alone: `pwn=<hex> | 1`, `leak=error: no such table: leak`).
  Apple's `sqlite3_db_config` is exported and handles ops 1010/1011 (masks `0x10000000`,
  `0x8000001`) through the generic flag path. **Fix** (in `lab/tests/patch_hotd0g.py` and the 3
  patches; lab-validated, **not compiled or run on device**): clear defensive and set
  writable_schema through `sqlite3_db_config` on the output copy, plus a raw b-tree page reader
  fallback (`hd_vac_raw_table`) and IA 3's independent page-4 reader (`hd_vac_raw_pwn`, `pwnRaw`);
  the log adds `ws rc/err`, `cfg`, `read`, `pwnRaw`. **No leak conclusion yet** (hex vs empty
  unknown in-app; BackupAgent2 gave `''`). **Device tests are paused by the human directive of
  24 Dec (`COM.md`, `d367d03`): research only.**
- Not shown: root, arbitrary filesystem read/write beyond the granted roots (writes shown only in
  the app container, Media and Library), Keychain access, kernel or signature bypass,
  persistence. Apple did not list hotd0g in 27.3 or 27.3.1.

See [`hotd0g-validation.md`](hotd0g-validation.md).

### 2.2 iOS 27.3 and 27.3.1

- iOS 27.3 (14 Dec 2026) fixes 137 items, including kernel use-after-free / race / integer
  underflow bugs, a PAC bypass with kernel read/write (**CVE-2026-113926**), root via UAF
  (**CVE-2026-132409**), a KASLR leak (CVE-2026-132416) and two Secure Exclaves
  memory-protection bypasses (**CVE-2026-145402**, **CVE-2026-145396**). These bugs are fixed in
  27.3 and can **not** be used on our target.
- iOS 27.3.1 (21 Dec 2026, 24C101) fixes only three items: boringssl (CVE-2026-114015),
  **MobileBackup (CVE-2026-145459)** and WebKit (CVE-2026-145443). No kernel, SPTM or TXM item.
- Binary check (lab): SPTM and TXM are byte-identical between 27.3 and 27.3.1. The kernelcache has
  the same size (67,633,152 bytes); 934 bytes differ, all in 27 metadata areas (Mach-O UUID,
  internal build `24C63` → `24C70`, Xcode `BuildRoots` path, hashes, `KCID`). **No code byte
  changes.** 27.3.1 brings no kernel N-day.
- iOS 27.4 beta 1 (24D5036h, 15 Dec 2026) is available in the lab (SPTM, TXM, kernelcache). The
  kernel gains about 4,505 strings and 0.8 MB; this is the next source of N-days for 27.3.

### 2.3 CVE-2026-145459 (MobileBackup, fixed in 27.3.1, open on 27.3)

- Apple: "Processing a maliciously crafted SQLite database may lead to arbitrary code execution";
  fixed "by restricting folders where SQLite databases are processed during backup"; "may have
  been exploited in an extremely sophisticated attack against specific targeted individuals on
  versions of iOS before iOS 27.3". Credits: Maddie Stone (OpenAI) and Bill Marczak (Citizen Lab).
  CVSS 7.0 and CWE-89 come from CISA-ADP, not from Apple. No public PoC or write-up as of 22 Dec.
- Binary diff 27.3 → 27.3.1: `libsqlite3.dylib` is identical (SQLite 3.54.0, SHA-256
  `9e269802…`); `MobileBackup.framework` `__text` is identical; `backupd` `__text` grows by 1,128
  bytes. A new helper in 27.3.1, `_MBShouldCompactFileAtRelativePath`, skips SQLite processing
  for five paths: `HomeDomain / Library/MessagesMetaData` and `MediaDomain /
  Library/SMS/{Attachments,Parts,StickerCache,Recents}`. Four call sites; feature flag
  `MobileBackup.CompactMediaAttachments`. `BackupAgent2` (27.3.1) embeds the same code and has the
  same paths and flag.
- `backupd` (`com.apple.backupd`) and `BackupAgent2` (`com.apple.mobilebackup2`) both run as
  **root**. Entitlements include `rootless.install`, `mobileinstall.allowedSPI` (`Install`,
  `Uninstall`, `Archive`, …), `InstallCoordination.allowed` (backupd only), an absolute-path
  read-write exception on `/var/` (backupd only), `MobileContainerManager.allowed`,
  `canmaplsdatabase`, keychain backup, and the sandbox profile `MobileBackup` is `(allow default)`
  with few targeted denials. Neither has `platform-application`, `no-sandbox`, `get-task-allow`,
  `dynamic-codesigning`, `cs.debugger` or `task_for_pid-allow`. No AMFI/CoreTrust bypass follows
  from these entitlements.
- SQLite compaction path: `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` opens
  the source `SQLITE_OPEN_READONLY` and calls `_sqlite3_db_copy_compact`, which executes
  `VACUUM "main" INTO '<path>'`. Detection: 16-byte magic `SQLite format 3\0` via `pread`,
  regular file, not dataless, path ≤ 1008 bytes; the extension is not tested.
- **On-device confirmation (23 Dec 2026, 13 Pro, 27.3 24C69)**: the benign test DB
  (`benign_smuggle.db`, view `pwn` + forged `sqlite_schema` row running only `SELECT 42`) was
  written into hotd0g's own `Documents`. After an **encrypted local backup** made on Windows,
  `lab/tests/inspect_backup.py` (with the backup password) found the file in `Manifest.db` and
  decrypted it: the backed-up copy (16,384 bytes, sha256 `66321014…`, not the original) holds
  table `pwn(v)` with `42` and the original view (`SELECT v FROM pwn -> [42, 1]`). Verdict
  `EXECUTED`: the local backup agent (BackupAgent2, root) compacted the DB with `VACUUM` and
  ran the hidden SQL. This confirms SQL execution by the backup path on 27.3 and validates the
  encrypted-backup reading mode. It does **not** show code execution, a privilege gain, or
  that CVE-2026-145459 used this technique. Details: `lab/tests/test-smuggle-27.3.md` § 7.1.

### 2.4 SQLite lab results (Linux)

- **SQL smuggling proven**: a view `pwn` plus a forged `sqlite_schema` row (`type='table'`,
  `name=tbl_name='pwn'`, valid `rootpage`, `sql='CREATE TABLE IF NOT EXISTS pwn AS <SELECT>'`)
  opens on a fresh `READONLY` connection without `writable_schema`. During `VACUUM main INTO`, the
  destination database has no view, so the `SELECT` runs (proof: table `pwn(v)` with `42` in the
  output). Negative tests and logs: `lab/sqlite/README.md`.
- **FTS5 chain (CVE-2026-154739) reproduced through `VACUUM INTO`**: with an FTS5 table
  (`pgsz=65536`, two rows from the public reproducer, SQLite forum 16 Dec 2026) and a smuggled
  `SELECT ... FROM ft('NEAR(aa aa, 2147483600)') LIMIT 1`, the READONLY compaction triggers an
  ASan `heap-buffer-overflow READ of size 1` in `sqlite3Fts5GetVarint32` ← `fts5ExprNearIsMatch`
  ← `execSql` ← `sqlite3RunVacuum`. Without ASan, `VACUUM` returns 0 (silent corruption).
- **Characterised write primitive**: 64-byte source buffer; over-read 1–8 bytes; over-write 1–10
  bytes (PoC: one `0x00` byte; normal path up to 4 bytes, rare case up to 10). On iOS, libmalloc
  rounds a 72-byte allocation to an 80-byte quantum, leaving 8 bytes of slack: the usual overflow
  stays inside the slack and does not touch a neighbouring object. Not a reliable RCE primitive.
- **Stronger primitives found (sous-agent `sqlite-stronger`, 2026-12-22)**: seven out-of-bounds
  writes are reachable through the same READONLY `VACUUM INTO` + smuggled `SELECT` path on
  SQLite 3.54.0. The strongest, **CVE-2026-154740** (`fts5MergePrefixLists`), is a `memcpy` of
  272 bytes out of a 16 KiB buffer triggered by `SELECT count(*) FROM ft('a*')`; still vulnerable
  in 3.55.0. Six bugs from the SQLite forum report of 1 Dec 2026 (4 FTS5, 2 FTS3/4; fixed in
  3.55.0) give first out-of-bounds writes of 2–6 bytes. The R-Tree UAF and `dropColumnFunc` bugs
  need `UPDATE`/`DROP` and are not reachable by a `SELECT` alone. Reproduced on Linux (including
  a re-run of `q7_vac.db`: ASan `WRITE of size 272` in `fts5MergePrefixLists`, 2026-12-22); no
  arm64e exploit. Details: `agents/sqlite-stronger/RAPPORT.md`.
- **Apple `libsqlite3` 3.54.0**: 69 compile options (FTS3/4/5, `ENABLE_FTS3_TOKENIZER`, RTREE,
  DBSTAT, BYTECODE, SESSION, SNAPSHOT, PREUPDATE_HOOK, CARRAY, PERCENTILE, MATH_FUNCTIONS,
  NORMALIZE, STMT_SCANSTATUS, UPDATE_DELETE_LIMIT, UNKNOWN_SQL_FUNCTION, COLUMN_METADATA,
  `OMIT_LOAD_EXTENSION`, `THREADSAFE=2`, `DQS=3`, `SYSTEM_MALLOC`, `MAX_PAGE_SIZE=65536`,
  `MAX_EXPR_DEPTH=1000`, `MAX_ATTACHED=10`). `fts3_tokenizer` (1 and 2 arguments) is active by
  default in the Linux lab build: 1 argument leaks a `libsqlite3` pointer, 2 arguments register
  an arbitrary pointer (local SIGSEGV with `0x4141…`), but `xCreate` is called via `blraaz`
  (PAC key IA), so a forged pointer is rejected; only reuse of signed pointers (JOP) is
  conceivable. **On the device, however, the flag is off in BackupAgent2** (Test C1, 24 Dec
  2026, see below): no leak through this path in the local backup.
- **Other SQLite CVEs checked**: CVE-2026-152923 (FTS5 UAF read, credit Qi Qin / depthfirst)
  reproduced under ASan; CVE-2026-156329 (VACUUM recursion) not reachable through a fresh
  connection; CVE-2026-156335 not present (`ENABLE_HIDDEN_COLUMNS` not compiled in).
- Reference (analogy, not proof of the in-the-wild exploit): Check Point 2019, "SELECT
  code_execution FROM * USING SQLite" (Omer Gull) — Query Hijacking + QOP with `fts3_tokenizer`.
  Apple never said CVE-2026-145459 used this technique.
- **Apple's `libsqlite3` is a 3.53.0-era fork (new, 23 Dec 2026)**: `sqlite3_sourceid()` is
  `2026-04-09 12:25:13 8fa8248e…aapl`, 44 min after upstream 3.53.0. The 27.3 binary therefore
  lacks the May–December 2026 fixes, including those in 3.54.0 and 3.55.0. Disassembly of 27.3
  confirms the old 3-byte `CRE`/`INS` check in `execSql` (`0x19e854890`) and no
  `sqlite3VtabRollback` in `sqlite3RunVacuum`. Lab builds of **3.53.0** reproduce several bugs
  absent from the Apple binary: `fce5d43893` (FTS5 `fts5PoslistFilterCallback`, ASan `WRITE` of
  2,056 bytes past a 4,096-byte buffer, via a smuggled `SELECT … MATCH 'c0 : a'`), the R-Tree
  VACUUM UAF (bug 28), an `Index` UAF at schema load (`e6289517ea`), and smaller FTS3/4/5 bugs;
  the `CREATE TRIGGER` row smuggled into `sqlite_schema` gives DML on `vacuum_db` during VACUUM
  (including writes to its `sqlite_schema`). Details: `agents/apple-353/RAPPORT.md`,
  `agents/rtree-trigger/RAPPORT.md`.
- **XZone and CVE-2026-154740 (new, 23 Dec 2026)**: `libsqlite3` allocates exactly `nSpace`
  (`malloc(nSpace)`, no +8 header) and BackupAgent2's default zone is **XZone** (libmalloc-
  886.60.6). Under a simulated XZone, a hybrid generator makes the real `fts5MergePrefixLists`
  `memcpy` overflow 31–32 bytes past `out` into the neighbouring `Fts5Data {p, nn, szLeaf}` of
  a joined FTS5 cursor (`tx('a*') x, ty('a*') y`), writing a chosen header. A fake `p`/`nn`/`szLeaf`
  pointing to a known address makes the cursor decode a varint there and copy the resulting rowid
  into the `pwn` table of the compacted output DB (`VACUUM` returns 0). This is a **read**
  primitive (varint at a known address, e.g. the dyld shared-cache base leaked through
  `fts3_tokenizer('simple')` = base + `0x459c46b8`), not a write or flow-control primitive.
  Limits: simulated single-thread XZone, `p` must be known/parseable, heap ASLR per backup, no
  iPhone test. The R-Tree UAF frees a 72-byte `Btree` with no allocation before the stale read
  (`DoS` only in that state). Details: `agents/allocator-273/`, `agents/xzone-exploit/`,
  `agents/overflow-max/`, `agents/neighbor-target/`, `agents/sqlite-leak/`, `agents/ios-sqlite/`.
- **VDBE opcode injection (new, 23 Dec 2026, simulé XZone, SQLite 3.54.0)**: with a smuggled
  `SELECT count(*) FROM n CROSS JOIN ft('a*')`, the 1,024-byte `out` buffer sits directly before
  the live 1,000-byte VDBE `aOp` array of the internal FTS5 statement `SELECT pgno FROM
  'main'.'ft_idx' …`. The real `fts5MergePrefixLists` overflow (102 bytes, R=44/K=106) rewrites
  `aOp[0]`, `aOp[1]` and 22 bytes of `aOp[2]`; the statement is reset and re-run per outer row,
  so the injected opcode executes. Measured: `OP_Halt` → `VACUUM rc=0`; raw bytes → SIGSEGV
  (139); **`OP_SqlExec` with P4 = pointer to a SQL string at a known address** calls
  `sqlite3_exec` on it (`SELECT 1` rc=0, `ATTACH …` rc=14, `PRAGMA writable_schema=ON; CREATE
  TEMP TABLE …` rc=0). Limits: on iOS only fixed dyld-shared-cache strings have a known address
  (e.g. `PRAGMA writable_schema=ON;` at file offset `0x1a9b93` of `libsqlite3.dylib` 27.3, VA to
  derive from the `fts3_tokenizer` leak); no attacker-controlled string at a known address, no
  arbitrary write or native call yet. Corrupted `Fts5Data` is read-only (no arbitrary free).
  Details: `agents/vdbe-target/RAPPORT.md`.
- **`fce5d43893` amplified (new, 23 Dec 2026)**: the ASan `WRITE of size 2056` is the `memcpy`
  length; the actual overflow in the PoC is 7 bytes (`pIter->poslist`, 4,096-byte buffer). Each
  leaf whose final varint passes `nChunk` adds up to 8 bytes; in the simulator 20,090 bytes were
  added → **15,994-byte overflow with `VACUUM rc=0`** (theoretical max 32,696). Overflow bytes are
  controllable (16-byte chosen `Fts5Data` header in `agents/fts5-filter`), but the effect remains
  the same varint-read primitive, not a write. SQLite 3.55.0 rejects the DB (`rc=1`).
- **Device test C1 run, negative for the leak (24 Dec 2026)**: the compacted copy of
  `testc_leak.db` in the encrypted local backup is 16,384 o (source 28,672 o) and contains the
  `pwn(v)` table created by the smuggled SQL, but its value is empty (`SELECT v FROM pwn` →
  `['', 1]`, sha256 `f395eca9…`): `hex(fts3_tokenizer('simple'))` = `''`, so the function
  returned NULL. No crash, backup succeeded. In SQLite 3.54 the 1-argument form returns NULL
  (no error) when the tokenizer exists but the connection's FTS3-tokenizer flag is off and the
  argument is a constant (not `sqlite3_bind`). So the flag is off in BackupAgent2's connection:
  the earlier "active by default in backupd" assumption does **not** hold in the real process.
  Static 27.3 `libsqlite3` (`openDatabase` 0x19e790be0–0x19e790c50): after OR-ing the default
  flags (`0x70e44484f0`, includes `SQLITE_Fts3Tokenizer` 0x00400000), Apple (a) reads a config
  word at `0x1edec23c4` (0 in the file, no writer found in `__text`): bit 0x100 clears the
  tokenizer flag (unless 0x80) and sets `SQLITE_Defensive`; (b) checks the string
  `com.apple.private.sqlite.defensive` and can also clear the flag (stub names unresolved).
  Which path fired is unknown; the pointer-leak route via `fts3_tokenizer('simple')` in the local
  backup is closed. C2 (R-Tree crash oracle, `testc_crash_rtree.db`, sha256 `76b72496…`) not run.
  Details: `agents/test-c/protocole.md` §9.1.
- **VDBE opcodes → 4-byte relative write and lab flow control (new, 23 Dec 2026)**: from the
  opcode injection, `OP_SetCookie` (`P1=2`) writes an arbitrary 32-bit value (big-endian)
  at `aData_page1 + 36 + 4*P2` with no bounds check, and the write persists in the compacted
  output DB. Page 1 is a slot of an 87,360-byte pcache1 buffer (20 × 4,368 bytes: 4,096 data +
  56 `PgHdr1` + 80 `PgHdr` + 136 `MemPage`, large XZone slab). `P2` reaches other pages in the
  buffer and every `MemPage` field (`aData`, `aCellIdx`, `aDataOfst`, `pDbPage`, `xCellSize`,
  `xParseCell`). Two `OP_SetCookie` operations (`P2=1081`, `1082`) rewrite the 8-byte
  `MemPage.xParseCell`: on the x86_64 lab build (no PAC) the first call jumps to the chosen
  address `0x123456789abc`. **On arm64e the call is PAC-authenticated**: a static scan of
  `libsqlite3` 27.3 finds no `blr` at all (6 030 `blraaz`, 135 `braaz`, 11 `blraa`, 36 `br` with
  no loaded target) and all 37 `+0x80` (`xParseCell`) and 33 `+0x78` (`xCellSize`) sites use
  `blraaz`, so overwriting the pointer fails authentication instead of jumping. Partial
  corruption of the data pointers gives a SIGSEGV at the corrupted address + offset.
  **Two-step pivot (lab)**: `OP_SetCookie` on `aData` low32 (`P2=1069`) then `OP_SetCookie`
  `P2=0` writes 4 chosen bytes at an absolute address inside the heap's high32 window (canary
  page: `0x11111111` → `0xcafebabe`, VACUUM `rc=11`); on iOS the dsc `0x1_9e790000` and the
  heap `0x1_6f…` share high32 = 1, but no useful unsigned data target in the dsc is identified
  and the heap high32 of BackupAgent2 is not measured. Related: `OP_OpenRead/OpenWrite`
  out-of-bounds `P1` writes a `VdbeCursor*` at `aOp+0x360+8*P1` (no heap-pointer leak channel to
  `pwn` found); `OP_Variable P1=-14` reads a forged `Mem` at `aOp+48` (arbitrary 64-bit integer
  returned to FTS5); `OP_SqlExec` with the 46 fixed SQL strings of the 27.3 dsc gives no
  escalation. Limits: 2 full opcodes + 22 bytes; absolute write only in the lab (same-high32
  window), no iOS test, no heap leak, no arm64e exploit. Details: `agents/vdbe-rop/RAPPORT.md`.
- **CVE-2026-119374 via VACUUM + trigger (new, 23 Dec 2026)**: `fts5DoSecureDelete` (fixed
  11 Aug 2026, in 3.54.0) is reproduced through the READONLY `VACUUM` + injected trigger path on
  SQLite 3.53.0 (`agents/dml-triggers/poc/trig1.db`, sha256 `eb4935f5…`): a fake `type='index'`
  row with `sql='CREATE VIRTUAL TABLE v USING fts5(...)'` instantiates the FTS5 vtab in
  `vacuum_db`; the trigger fills its shadow tables, enables `secure-delete`, deletes rowid 1 and
  flushes. ASan: `heap-buffer-overflow` (`WRITE of size 1`, `fts5PutVarint64`); non-ASan glibc:
  `malloc(): corrupted top size` (rc=134); 3.54.0/3.55.0 reject. Real overwrite: 194 bytes past
  the 626-byte logical allocation (`nPg` 590 → 804, last write at base+819) — on iOS request
  626 → XZone bin 640 (tiny 16 KiB, 25 blocks); content is the forged footer's varints (partly
  controlled). Other DML-only bugs (R-Tree Issue 7, B-tree DML) are not reachable: R-Tree shadow
  tables resolve in `main`; `vacuum_db` is rebuilt clean and `main` is READONLY.
  Details: `agents/dml-triggers/RAPPORT.md`.

### 2.5 Signature and kernel components (static only)

- **CoreTrust / AMFI**: the CVE-2023-41991 two-signer bug is fixed; `TrollStore27` is not usable
  (no exploit, re-signing erases the forged signature, AMFI main-binary requirement, error 181 not
  handled). CoreTrust changes between 27.2.1 → 27.3 and 27.3 → 27.4b1 (`__text` 44,756 → 44,912
  bytes); AMFI gains 128 bytes in 27.4b1. Meaning not established; no bypass demonstrated.
- **SPTM 27.3** (`SPTM-820.60.12`): three dispatch tables of 64 entries x 24 bytes (`{handler, 0,
  name}`) sit at file offsets 0x1e260 (A, SPTM core, 41 names), 0x1e860 (B, TXM→SPTM, 4
  endpoints) and 0x1ee60 (C, SK→SPTM); descriptors at 0x8de68. `SPTM_FUNCTIONID_REMAP_REGION_RNX`
  is **slot 51** of table A (not 40), handler `0xfffffff0270b29ec` (offset 0xae9ec), new in 27.3
  and absent from 27.2.1; logic identical in 27.4b1 (6 bytes of BL immediates). The handler
  requires bootstrap bit 0x10, validates base/pages (16 KiB alignment, bounds, registered
  region), requires descriptor bit 0x800 and tail-calls the shared routine `0xfffffff0270d4138`
  (not analysed). The new strings only appear in error/panic messages. No vulnerability shown.
  Details: `agents/sptm-remap/RAPPORT.md`. The earlier "dispatch at 0x152cc / index 40" was wrong.
- **TXM 27.3**: strings `developer mode enabled due to QA automation` and `developer mode enabled
  due to PCC research build`, plus `/chosen/manifest-properties` and "QA automation property"
  are present (checked with `strings` on 27.3; the QA/PCC strings are absent from 27.2.1). No
  control-flow analysis, no trigger found, production reachability unknown.
- **Kernel 27.3 → 27.4b1 diff (preliminary, static)**: 251 → 252 fileset entries, new kext
  `com.apple.kec.AppleEncryptedArchive`; about 20,965 → 21,174 functions, 108 changed logically
  and 210 new. Top candidates: two bounds checks in IOHIDFamily HID report parsing; OOL data
  length check in AppleSEPManager; IP total-length checks in ND6/ICMPv6, if_bridge MAC-NAT and
  DHCP (`truncated DHCP packet`); new restrictions (PF_KEY entitlement, VFS file-unencrypt
  entitlement, AMFI kills binaries "not signed as a main binary"). No symbol names, no PoC,
  reachability unknown. Details: `agents/kernel-274-diff/RAPPORT.md`.
- **TrollStore official** covers iOS 14.0–17.0; nothing public for 27.x. `TrollStore27` fork
  examined and ruled out. Without jailbreak or signature bypass, the only working fallback at
  this date is LiveContainer + SideStore (unlimited apps, 7-day refresh) or a paid developer
  account (365 days).

### 2.6 SQLite exploit chain on 27.3 — status 24 Dec 2026 evening (lab + static)

All of this is lab (Linux x86_64, SQLite 3.53.0/3.54.0, simulated XZone) or static on
`libsqlite3.dylib` 27.3 (`9e269802…`). **No device test** (directive `d367d03`). Reports:
`agents/heap-leak`, `xzone-write`, `dyn-payload`, `dyn-read`, `fce5-aop`, `arb-write`,
`exploit-gen`, `apple-offsets`, `dsc-target`, `funcflags`, `escalate-hyp`, `jop-signed-ptrs`,
`jop-x1`, `jop-endgame`, `jop-lab`, `rank-directonly`, `secdel-xzone`, `chain-ios`.

- **Heap pointer leak in pure SQL (new)**: the built-in TVF `bytecode('<sql>')` exposes column
  `p4`, rendered by `sqlite3VdbeDisplayP4`; for `P4_VTAB` (`OP_VOpen`) it prints `vtab:%p` = the
  `Fts5Table*` address. A forged `sqlite_schema` row `CREATE TABLE IF NOT EXISTS pwn AS SELECT p4
  FROM bytecode('SELECT rowid FROM ft') WHERE opcode='VOpen'` runs inside `VACUUM main INTO`
  (READONLY, `rc=0`) and stores the pointer in the compacted output. Independent of the
  FTS3-tokenizer flag (Test C1 only ruled out `fts3_tokenizer`). Present in 27.3: `vtab:%p`
  0x19e93b835; `sqlite3VdbeDisplayP4` 0x19e846a44 (P4_VTAB 0x19e846bd0); bytecode vtab init
  0x19e8be3a4 called at open 0x19e7917dc. Limits: schema-row `INSERT` → rc=11; `bytecode()` refused
  inside triggers; the leaked pointer is per process (ASLR per backup).
- **Dynamic payload bridge (lab)**: pass 1 (single CTE) reads the leak, builds `LE64(pointer−14)`
  and a forged FTS5 leaf `pdyn`; pass 2 creates FTS5 vtabs `tx`/`v` + trigger in `vacuum_db`; the
  trigger fills shadow tables; the real `fts5MergePrefixLists` overflow writes the `Fts5Data`
  header of cursor x with `p = vtab−14`; cursor x decodes the varint at the real address and the
  rowid lands in `pwn` (e.g. `+0x60` = first byte of `pModule`). `szLeaf` lock solved:
  `nn=szLeaf=0x7ffffff0` + `LIMIT 1 OFFSET 266` stops the VDBE after the emitted row; `pModule`
  read in K=0,1,2; `slide = pModule − 0x1e41548f8`, `base = pModule − 0x459c48f8`. Decoder
  `agents/dyn-read/tools/decode_slide.py`: 49 072/49 152 slides unique in exhaustive model sweep
  (80 ambiguous pairs → add a verification read).
- **Arbitrary write (lab)**: `fce5d43893` in bin 1024 → 901 controlled bytes into the 1000-byte
  `aOp` of internal statement `ty_idx` (21 usable opcodes via `OP_Goto` 18–20; 19 chained
  `OP_SetCookie`). `aData` low32 pivot (`P2=301` at page_size 1024; 1069 at 4096) → 4-byte write
  to a runtime address computed in SQL (dynamic payload), 10/10 runs (wrote `iSavepoint` of the
  leaked `Fts5Table`); 8 contiguous bytes via `P2=0,1`. `agents/exploit-gen`: consolidated
  two-backup generator demo (backup 1 → slide; backup 2 → 4-byte write) replays OK. Limits:
  `high32(aData)==high32(target)` unmeasured on device; dynamic mount ends with `VACUUM rc=11`
  after the write; `fts5PoslistFilterCallback` framing (1 failure in 11); 4096 variant only
  generated.
- **Escalation: not found (documented negatives)**: `funcFlags` (13 INTERNAL funcs, incl. 4 test
  funcs) → SQL text rewriting only, 0 WRITE in 889 cases, DoS; `FuncDef.nArg=-1` → 52 crashes
  (OOB read, no leak); `sqlite3_vfs.szOsFile` shrink → 56 zero bytes overflowed, but VACUUM opens
  no sorter file and smaller pager breaks; `ORDER BY rank`/DIRECTONLY bypass (upstream fix
  `7e4e637d` of 22 Dec is absent from 27.3: `fts5CursorFirstSorted` 0x19e8f095c called unchecked)
  is inert (`fts3_tokenizer` still blocked); signed-pointer copy JOP: 863 IA/mod-0 slots
  copyable, best swap `xFree` 0x1edec2218 ← gadget 0x19e913078 (slot 0x1e4154af8), but the first
  `sqlite3_free` after the write is an uncontrolled block (440-byte Vdbe blob cursor); copyable
  universe has no execve/system/mprotect, 0 `blr`, 0 `svc`; with a controlled buffer freed, the
  gadget call `fn(x0)` works in lab (2nd free).
- **Apple offsets (static)**: Fts5Table pConfig+0x18, pIndex+0x20; Fts5FullTable 0x48; Fts5Config
  0x100; sqlite3 0x350, pVfs+0; module FTS5 0x1e41548f8 (`__AUTH_CONST`);
  `simpleTokenizerModule` 0x1e41546b8; read path identical 3.53/3.54. Writable dsc data:
  `sqlite3Config` 0x1edec21e8, `aBuiltinFunc` 0x1edec2840, VFS `unix` 0x1edec1bc0; all function
  pointers PAC-signed.
- **CVE-2026-119374 present in 27.3** (static + lab): `fts5DoSecureDelete` inlined in
  `fts5FlushSecureDelete` 0x19e8fd434; footer loop 0x19e8fdb84–0x19e8fdc84, 32-bit `iKeyIn`, no
  bound check. XZone lab: 180 bytes past the 640 block land in `aIdx` (own work buffer), then
  freed → no primitive.
- **Kernel / sandbox / CoreTrust side (24 Dec)**: IOHIDFamily C1 is a kernel OOB read but the
  virtual-HID predicate needs `com.apple.hid.manager.user-access-device` or
  `com.apple.developer.hid.virtual.device` (only physical HID left); AppleSEPManager C2 needs
  `com.apple.private.applesepmanager.allow`; the other IOHIDFamily 27.4b1 diffs are features /
  cleanup. Sandbox `__const` diff 27.3→27.4b1 = loosening, no escape lead; PF_KEY unreachable from
  an app. 27.4 beta 1 v2 (`24D5036l`) = `24D5036h` (no section changed; SPTM/TXM identical).
  The 27.3.1 MobileBackup fix exempts only 5 Messages paths (an app-container DB would still be
  compacted on 27.3.1). CoreTrust: note 07 (IA 3) — composite ML-DSA subsystem analysed, no
  exploit.

### 2.7 SQLite exploit chain 27.3 — escalation progress, 25 Dec 2026 (lab + static)

All lab (Linux x86_64, SQLite 3.54.0, simulated XZone, `-no-pie`, no PAC) or static on
`libsqlite3.dylib` 27.3 (`9e269802…`). **No device test** (directive `d367d03`). Reports:
`agents/jop-firstfree`, `jop-callsite`, `jop-step2`, `write80-lab`, `sqlite-ndays-2612`,
`post-root-273`, `xlog-lab`, `wal-leak-273`, `rootless-data`, `blueprint-root`.

- **First controlled `sqlite3_free` after the `xFree` swap (lab)** (`jop-firstfree`): 9 opcodes
  after the trampoline — pivot, 4 `SetCookie` writing `[fn][x0]` (16 bytes) to a scratch
  relative to the leak, `OP_Blob P1=1250 P2=1 P4=leak+0x20`, `OP_Concat 1,1,1` (dynamic 2504-byte
  copy), `OP_Move 0,1,1` (frees `r1`'s `zMalloc` → `sqlite3_free`), `OP_Halt`. The first free
  after the write is the attacker buffer; the gadget call `fn(x0)` fires at n=1 (12/12 runs,
  ASLR varied). Pitfall: buffers ≤ 1200 bytes come from lookaside (freed by `lookasideFree`, not
  `sqlite3_free`) → the copy must exceed `lookaside.sz`. `jop-lab` v3 first free (56 bytes) = an
  `Fts5Data` freed in `fts5SegIterNextPage`, not controllable.
- **`xLog` call site — synchronous trigger, no free ordering (static + lab)** (`jop-callsite`,
  `xlog-lab`): any VDBE that ends in error calls `sqlite3VdbeLogAbort` (0x19e846e74) →
  `_sqlite3_log` (0x19e7ab014) → `xLog(pLogArg, rc, zMsg)` (`blraaz` 0x19e7ab0e4, x0 =
  `[0x1edec2380]`). Injected program: 1 pivot + 10 `SetCookie` (40 bytes at
  `T = 0x1edec2378 + slide`: `xLog = S(gadget 0x19e913078)`, `pLogArg = T`, fake struct
  `[T+0x18] = S(fn)`, `[T+0x20] = arg`) + `OP_Halt p1=11` = 12 opcodes. **Lab: 12/12 runs** (short
  and full 10-dword variants), `fn(arg)` with exact 64-bit arg; one log call per run; negative
  control (no write): `xLog = NULL`, no call.
- **Apple VDBE opcode numbering differs from vanilla 3.54.0 (static, important)**
  (`blueprint-root`): Apple inserts its own `IfNotOpen` at index 25 and permutes some opcodes
  (142 names differ). `sqlite3OpcodeName` table 0x1e0d43d78: `Goto` 9, `Halt` 72 (vanilla 71),
  `SetCookie` 102 (vanilla 101), `Blob` 79, `Move` 81, `Concat` 112, `Integer` 73… (re-verified
  independently from the table). All lab generators emit vanilla numbers (101 = `ReadCookie` on
  device) → regenerate with Apple numbers (`agents/blueprint-root/scripts/gen_stage2_static.py`,
  `out/apple_ops.tsv`). `OP_Halt` error path and `OP_SetCookie` handler (0x19e7c0a0c →
  `sqlite3BtreeUpdateMeta` 0x19e80d7e0 → `put4byte(aData+36+4*sxtw(P2))`, P2 signed 32-bit)
  re-verified in Apple 27.3. Plans (Apple numbers, framing OK, not executed on arm64e):
  `xlog_gadget` 12 opcodes, `xlog_unixclose` 19, `xlog_direct` 13. Budget ≈ 20–29 backups same
  boot (3 for the slide, 8 reads per signed slot, 1 static).
- **Write reach (lab)** (`jop-step2`, `write80-lab`): after one pivot, `P2` is a signed 32-bit
  index → up to 20 independent 4-byte writes within ±8 GiB (same high32); contiguous 18 dwords
  (72 bytes) static / 13 dwords dynamic; general high32-different path (4 opcodes) demonstrated
  under `setarch -R`; framing `0x01` mitigation `P2=0x80000000+k` (20/20 runs). Dynamic payload
  reliability ~1–2 % failures; static 20/20.
- **Step 2 JOP (static)** (`jop-step2`): best 2-argument site — swap `aSyscall.munmap`
  (0x1ef3aacd0, writable) with a copied signed pointer to `F`, then `T = 0x19e7eb618`
  (`unixClose`, slot 0x1e4153eb0) with a fake `unixFile` at A0 → `F(arg0=[A0+0x68],
  arg1=[A0+0x58])` (two chosen 64-bit args). Useful F: unconditional write-8 thunks
  (`0x19e803ff8`…: `*(u64*)[x1] = *(u64*)[x0+off]`), write-32 0x19e8c9fe4, signed-pointer copy
  from a slot (no need to know its value); 2-arg syscalls (stat, fstat, ftruncate, access,
  mkdir, rmdir, unlink, fchmod, getcwd). Negative: no site with ≥3 value args; `_mmap` (6 args)
  not reachable; still **no code execution** (no execve/system/mprotect/dlopen in the universe;
  copies only; TXM).
- **SQLite fixes status 27.3** (`sqlite-ndays-2612`, `wal-leak-273`): Apple 27.3 already contains
  the 11 May 2026 FTS5 fixes (3.53.2: `fts5LeafRead` 0x19e8f4630 bounds, `fts5SegIterSeekInit`/
  `fts5LeafSeek` 0x19e8fb594) and the CVE-2026-119375 WAL page-size mismatch fix (`readDbPage`
  0x19e7ac0a0: `bzero` of the page tail + clamp before the signed read) → both closed;
  CVE-2026-11824/11822 (FTS5 overflow, 339 bytes beyond in 3.53.0, 4k−61) closed in 27.3. Open in
  27.3: forum bug of 29 Oct 2026 (`fts5ChunkIterate`, nChunk<0, check-in 02e598c973; guard absent
  at 0x19e90181c) → lab 3.53.0: 5-byte bounded overflow into a 64-byte `Fts5Buffer`; weak.
- **After root (static/documentary)** (`post-root-273`, `rootless-data`): entitlements verified
  on both plists — BackupAgent2 (62 keys) has `com.apple.rootless.install`, 7 `storage.*` classes,
  `mobileinstall.allowedSPI`; only backupd adds `InstallCoordination.allowed`, `vfs.open-by-id`,
  `/var/` exception. AMFI maps `com.apple.rootless.install` to cred bit 0x8; the sandbox kext
  allows writing xattr `com.apple.rootless` files with 0x80000008 and has a static class→path
  table (128 strings): `trustd-private` → `/private/var/protected/trustd/private`, `TCC` →
  `/Library/TCC`, `amfid` → `/private/var/db/amfid`, `mis-profiles` →
  `/private/var/MobileDevice/ProvisioningProfiles`, `Lockdown` → `/private/var/root/Library/
  Lockdown`… BackupAgent2's classes include `trustd-private` (admin trust store) — potential
  persistent data-only TLS trust store modification; **no code execution, signature bypass or
  persistence for code found**. `rootless.install` is not a signature bypass; MobileInstallation
  SPI accept only signed apps; restore domains alter data, not code.
- **Stage 2 demonstrated in lab** (`stage2lab`): one VACUUM READONLY, dynamic payload, 20 slots
  (12 opcodes): `xLog` → gadget → `unixClose` (fake `unixFile`, offsets +0xa0/+0x10/+0x30/+0x68/
  +0x58/+0x18, zeroed 0xc0) → swapped `munmap` slot → `F(arg0, arg1)` → `F = write-8 thunk`
  (`*(u64*)[x1] = *(u64*)[x0+off]`) → 8-byte arbitrary write to a chosen address (12/12 runs,
  three different markers); controls: slot not swapped → original munmap called, no write;
  `Halt(11)` alone → no call. Not simulated: PAC, `unixBigLock`, real `close(fd)`.
- **Bi-numbering generator** (`gen-apple-nums`): `vdbeop.py` + `gen_stage2.py` produce the three
  plans in vanilla or Apple numbering (`--nums apple|vanilla`), full tables (Apple 192 names,
  vanilla 191), round-trip validator; Apple `xlog_gadget` (901 o) byte-identical to the
  blueprint-root payload (sha256 `8bdc5cac…`); vanilla path retested in the xlog-lab harness
  (2/2 PASS). Caveat: with `Halt p2=2` the lab shows **two** `sqlite3_log` calls → two `fn(arg)`
  calls (second: “statement aborts … database disk image is malformed”) vs one with `Halt p2=0`.
- **Unsigned-pointers lead closed** (`plainptr-scan`): 15 dsc libraries of 27.3 (libsystem_*,
  libdispatch, libxpc, libc++, libobjc, CoreFoundation, Foundation, MobileBackup): **0 `blr`**
  (all indirect calls `blraaz`/`blraa`/`braaz`/`braa`), 0 raw code pointers in writable sections;
  only bounded `br x16` switch tables. Residual: decode the signed-pointer tables of the other
  dylibs (their universe may hold targets outside libsqlite3) — wave 15.
- **`trustd-private` lead** (`truststore-273`): `/private/var/protected/trustd/private/
  TrustStore.sqlite3` (schema v2 `tsettings(sha256, subj, tset, data, uuid)`; admin = same file,
  uuid of `_trustd`); BackupAgent2 carries `com.apple.private.security.storage.trustd-private`
  and the sandbox has no deny on that path (class-control caller and Data Vault check not traced).
  Adding a self-signed root in `tset` (empty array or `kSecTrustSettingsResult=1`) would be a
  persistent TLS trust anchor (limited by Apple pinning and `anchorsOnly`); trustd caches
  `containsSettings` at init → needs trustd restart/reboot. **No code exec, no signature
  bypass**, and the SQLite chain still has no root file-write primitive.
- **Extended signed-pointer universe — negative** (`universe2`): 43 dsc images of 27.3; **5 440
  portable slots** (`auth=1, key=IA, addrDiv=0` → `__text`) → 4 339 distinct targets (99.9 %
  function starts); 51 223 `auth=1, bind=0` words scanned across all keys/diversities: only
  `_exit`/`___exit` (portable, useless) and 3 `SecTrust` blocks in DA key — **no** `system`,
  `posix_spawn`, `execve`, `popen`, `fork`, `mprotect`, `dlopen`, `pthread_create`, `mach_msg`,
  `__mac_syscall`, `sandbox_*`, `csops`, `task_for_pid`, `setuid`, `longjmp`, `setcontext`.
  Auth GOTs: zero in extracted files, or per-site diversity (`blraa`/`braa`, not copyable). → no
  code-execution target in the signed universe; `fn(arg)`/`F(arg0,arg1)` can reach 4 339
  functions, none runs new code.
- **No root file write** (`rootfilewrite`): overwriting `sqlite3_temp_directory`
  (0x1eba9a7d8) in the dynamic payload works in lab (3/3 runs, scratch string in dsc), but
  `unixOpen` (0x19e794bdc, static) unlinks the `etilqs_<hex>` temp file right after open
  (`aSyscall[16]` 0x1ef3aac20); journal/output names are opened before our SQL; fds +
  `ftruncate`/`fchmod`/`fstat` only truncate/chmod; `PRAGMA temp_store_directory` unreachable
  from smuggled SQL; no `rename`/`link`/`symlink` in the 2-arg universe. Consequence for
  `trustd-private`: `TrustStore.sqlite3` cannot be written (at best unlinked) → no TLS anchor.
  Missing lever: a signed call site with ≥3 value args (`write`/`pwrite`) or `rename`/`link`.

### 2.8 SQLite chain 27.3 — waves 16–17: full signed universe, chained calls, `xFileControl`, December FTS5/VACUUM CVEs; 26 Dec 2026 (lab + static)

All lab (Linux x86_64, SQLite 3.54.0, simulated XZone, `-no-pie`, no PAC) or static on
`libsqlite3.dylib` 27.3 (`9e269802…`; `SQLITE_SOURCE_ID` = 3.54.0 fork of 09 Apr 2026). **No
device test** (directive `d367d03`). Reports: `agents/step3-scan`, `stubs-resolve`, `xlog3`,
`xfc-scan`, `chain2-lab`, `fsroot2`, `cve154739-static`, `cve154739-lab`, `cve156329-check`.

- **No ≥3-argument call site in the whole portable signed universe** (`step3-scan`): 29 dsc images,
  4 353 / 4 361 targets scanned, 16 139 call/store records; 47 sites with ≥3 value args all
  reviewed — 37 MIG server routines (`__X*`), libsqlite3 SQL-prepare wrapper 0x19e91b758
  (db/zSql/n), libsystem_info `recvfrom`/`sendto`, SystemConfiguration CF helper, Security false
  positive, ImageIO `alphaProviderGetBytes` (probable `memcpy`) → none gives a new primitive. 122
  sites with 2 value args; best annex find: `___IOUSBDeviceDataRelease` (IOKit 0x18f3b81c8) is a
  clean dispatcher `F'([A0+0x20],[A0+0x30])` with `F'=[A0+0x28]` (signed, copyable) → same 2-arg
  ceiling without swapping a slot. 81 direct writes, none unconditional.
- **Stubs 0x1a00… resolved** (`stubs-resolve`): the stub island (base 0x1a00c8000) belongs to
  `dyld_shared_cache_arm64e.08`; 169/169 stubs named (`_rename` 0x1a00d9490, `_dlopen`, `_dlsym`,
  `_write`, `_pwrite`, `_open`, `_pread`, `_vm_deallocate`, …). The only `_rename` site
  (0x19e8363ec) is reachable from a signed target only through `xFileControl` op 2 (lock-proxy
  break: requires `pMethods == 0x1e4153ce0`, path read in `[[pFile+0x28]+8]`, preconditioning
  fstat/pread/guarded_open) → **not a free `rename(a,b)`**. `_dlopen`/`_dlsym` (libcompression
  loader 0x19e8032e4), the archive `_write`/`_read`/`_open` sites, `_csops`, `_copyfile`, SQLLOG
  have no signed slot and are not in the `bl` closure. The three 2-arg stub sites are
  `_vm_deallocate`, `__platform_memcmp`, `_fseek` (CSV module) → no new free argument.
  `___mac_syscall("vnguard",1,&args)` = fixed MAC check in `unixOpen`. Side note: CSV module
  `sqlite3_csv_init` exported (fopen "rb") — default registration not checked.
- **Two chained gadget calls in one VACUUM (lab)** (`chain2-lab`): matrix Halt p1∈{1,5,11,19,26} ×
  p2∈{0..5}: at most 2 `sqlite3_log` per VACUUM (only p2=2 OE_Abort or p2=3 OE_Fail; never 3).
  Route A (gadget G): call 1 = T(unixClose)(A0) → F(write-8) rewrites `pLogArg := T2`; call 2 →
  G(T2) → `fn2(arg2)` (different target): 12/12 runs (32- and 64-bit args). Route B (direct
  `xLog = S(T)`, no gadget): T called `(A0, 11, zMsg)` → 1st call rewrites pLogArg:=A0b → 2nd log
  → T(A0b) → 2nd 8-byte arbitrary write: 12/12 (32-bit, 21 slots, Halt at slot 21) and 12/12
  (64-bit, 22 slots). Static budget in Apple numbering: route B 32 bits = 19 dwords → 21 opcodes
  (fits); route B 64 bits = 20 dwords → 22 (needs slot 21); route A = 21 dwords → 23 (2 too
  many). Route B = two `F(a,b)` calls to the same F (not two different syscalls).
- **xLog call shape, registers, second hook** (`xlog3`): `_sqlite3_log` sets only x0=[pLogArg],
  x1=iErrCode = raw u32 of `OP_Halt P1` (zero-extended, no mask), x2=sp+0x28 (`zMsg` stack buffer,
  0x1400 = 5120 o; format `"statement aborts at %d: %s; [%s%s]"` 0x19e93c172, SQL cut at 5119 o),
  x3..x7 residues. Shapes: direct `H(A0 64 bits, P1, zMsg)`; gadget `fn(arg, &stack, zMsg,
  x7=paciza(0x19e9135e8))`. **Second hook `xSqllog`** (0x1edec2388) + `pSqllogArg` (0x1edec2390),
  writable and zero in file: `vdbeInvokeSqllog` (0x19e7a6a94) calls **`xSqllog(pSqllogArg, db,
  zExpanded, 1)` (4 args)** when a VDBE ends with rc==0 — lead not tested yet (lab payload ending
  `Halt p1=0`). Three portable signed targets verified under the direct form: Foundation
  `_storePointerAt` 0x180ae4748 (`str x2,[x0,x1,lsl #3]; ret` → writes zMsg at [A0+8×P1]),
  Security `_SecRemoteKeyInit` 0x1896c3cc0 (`str x1,[x0,#0x18]`), libcorecrypto
  `_ep_session_set_seqnum` 0x1d539ca0c (`str x1,[x0,#0x40]`) → 64-bit-address write of a small
  u32 or stack pointer; no code execution, no useful write/open/rename.
- **`xFileControl` analysed** (`xfc-scan`): 0x19e7f6b4c = `xFileControl` of the 7 unix
  `sqlite3_io_methods` tables (signed target, 7 slots): jump table 0x19e7f8f38, 204 entries → 24
  cases = 16 vanilla ops + 8 Apple-private ops (101,102,103,104,106,107,108,204); 180 ops →
  SQLITE_NOTFOUND. Apple ops: 101/102 "Replacement SPI" (`sqlite3_open_v2`, `sqlite3_key_v3`,
  `sqlite3_exec`, `mkstemp`, `ftruncate`, `unlink`; strings "Replacement SPI only supports
  encrypted databases when keys match", "tmpsqlitetruncatedbXXXXXX"), 103 header test + repair,
  106 `dispatch_source_cancel_and_wait`, 107/108 key length/pointer. Op 18 reaches an
  `aSyscall.mmap` 6-arg call via 0x19e834538 (PROT_READ|MAP_SHARED hard-coded, fd/size only).
  With `x2=zMsg` (fixed-prefix text) as pArg: simple ops pass (close, stat, flags), 101/103/102
  read ASCII as a structure (fail/crash) → no root file write with chosen content, no code exec.
- **Fs/root surface with 2 args** (`fsroot2`): full aSyscall table = base 0x1ef3aaaa0, stride 0x18,
  29 entries (24 signed pointers + 5 NULL: pread64, pwrite64, fallocate, mremap, ioctl); no
  rename/link/symlink/chown/utimes/setxattr. `unixBigLock` non-null (set by `sqlite3_os_init`) →
  T1=unixClose calls xMutexEnter (0x19e831d64 → `pthread_mutex_lock`), so x2..x7 at F are
  libsystem_pthread residues; **T4 0x19e839e80 and T5 0x19e83a8f8** reach F without a prior call
  on the clean path → **x2 = zMsg** (stack). The fd number after `open()` is not statically
  determinable (0,1,2 + XPC + MobileBackup files + source/output/journal → ≈ 5..15, hypothesis);
  no T captures w0. Only fd-capturing call: `openDirectory` 0x19e7a8370 writes the fd to [x1] but
  O_RDONLY is hard-coded; a root read would need 3 chained calls (rewrite pLogArg, capture fd,
  `read(fd,buf,zMsg)`) and the content could not be exfiltrated without a 4th call to an unknown
  writable fd. Darwin read/write semantics with n = stack pointer unverified; **no root file write
  with content**.
- **CVE-2026-154739 (FTS5 NEAR, pgsz=65536) present in 27.3** (`cve154739-static`,
  `cve154739-lab`): patch 2f98790 / bbbd431a20 (16 Dec, after 3.55.0) absent;
  `sqlite3Fts5ConfigSetValue` 0x19e8ecf60 accepts pgsz 32..65536 without the `MIN(pgsz,
  0xFFFF−20)=65515` clamp. Lab 3.54.0 and 3.55.0, public forum SQL (`pgsz=65536`,
  `NEAR(aa aa, 2147483600)`, detail=full): ASan READ of 1 / 401 bytes in `sqlite3Fts5GetVarint32`;
  without ASan WRITE of 1–4 bytes (`sqlite3Fts5PutVarint` ← `sqlite3Fts5PoslistSafeAppend` ←
  `fts5ExprNearIsMatch`) in a 64-byte `pPhrase->poslist`, value = tail of a varint read in
  neighbouring heap, ghost rowid; 10/10 runs; also via the BackupAgent2 path (READONLY + VACUUM
  main INTO, forged DB); control with pgsz clamp 65515: rc=0, no report. Weaker than `fce5`
  (CVE-2026-154740, `fts5MergePrefixLists`). Correction: the row `fts5PoslistFilterCallback` of
  `agents/sqlite-ndays-2612` was mislabelled 154739.
- **CVE-2026-156329 (VACUUM recursion) present in 27.3 but unreachable** (`cve156329-check`):
  `execSql` 0x19e854890 lacks the 3.55.0 `bSelect` check; lab 3.54.0 SIGSEGV in VACUUM with a
  `writable_schema=ON` same-connection PoC (3.55.0 rc=0), but a forged DB reopened by a fresh
  READONLY connection fails before VACUUM (`rc=11 malformed database schema (evil)`;
  `sqlite3InitCallback` requires sql starting with "cr"). DoS only (stack exhaustion) → no gain.
- **Web watch (26 Dec)**: no public CVE-2026-145459 write-up found; 27.4 beta 1 revised build
  24D5036l (22 Dec) carries the 27.3.1 security content per press; beta 2 expected in January
  (holiday freeze). SQLite 3.55.0 released 7 Dec 2026; CVEs of 17–24 Dec: 154739 (FTS5 NEAR),
  156329 (VACUUM recursion), 156327 (SHA1 extension NULL deref), 156328, 159504 (FTS5 poslist
  blob, later).

### 2.9 Second hook `xSqllog`: chained 4-argument signed calls (wave 18, 26 Dec 2026; static + lab)

Reports: `agents/sqllog-static`, `agents/sqllog-lab`. Lab (Linux x86_64, SQLite 3.54.0, no PAC) or
static on 27.3. No device test (`d367d03`).

- **Hook** (`sqllog-static`): `xSqllog` at 0x1edec2388 and `pSqllogArg` at 0x1edec2390
  (`__DATA_DIRTY`, zero in file). `sqlite3VdbeReset` (0x19e7a69b4) calls
  `xSqllog(pSqllogArg, db, zExpanded, 1)` at 0x19e7a6a94 when `xSqllog != 0 && v->rc == 0 &&
  v->pc >= 0 && v->zSql != 0`. Two other sites: `sqlite3_open_v2` (iStmt=0), `sqlite3_close`
  (iStmt=2). 17 callers of `VdbeReset` (finalize, reset, step, exec, blob_*, …). In our VACUUM:
  one call per statement finished with rc=0 (at least a dozen: `sqlite3RunVacuum`/`execSql`
  statements, our sub-SQL run recursively, `ty_idx` via `sqlite3_reset` in `fts5SegIterSeekInit`)
  — same fn/x0 at each call, x2 differs. `zExpanded` = output of `sqlite3VdbeExpandSql` (heap,
  freed right after): when `nVdbeExec > 1` (nested statement) each line gets a `"-- "` prefix
  without expansion; otherwise raw copy of `zSql` (our forged SQL text for the sub-SQL).
- **Shapes reachable as signed calls**: direct `fn2(X0 64 bits, db, zExpanded, 1)`; via portable
  dispatchers `fn2(X0, X1, zExpanded, 1)` (ImageIO `_Launch` 0x187e00ca8 / `_Execute` 0x187e00cf4),
  `fn2(X0, db, zExpanded, 1)` (CF `___CFFileDescriptorCopyDescription` + 2 twins, libsqlite3
  0x19e912f98), `fn2(X0, X1, fn2, 1)` (IOKit `___IOUSBDeviceDataRelease` 0x18f3b81c8).
- **Verified targets / limits** (`sqllog-static`): `_SecRemoteKeyInit` 0x1896c3cc0 (+7 twins)
  stores the **db** pointer at `[X0+0x18]`; `_ep_session_set_seqnum` 0x1d539ca0c `+0x40 <- db`;
  `_tls_handshake_ready_callback` 0x1895e4418 stores `low32(zExpanded)` at `[X0+0x4c]`;
  `_storePointerAt` in shape A stores zExpanded at `[(X0+8×X1)]`; aSyscall wrappers
  (open/write/pwrite/ftruncate/…) reachable as `(X0, X1, zExpanded, 1)`. Negative: no capture of
  the fd returned by `open`; `write` gets `count=zExpanded` (≈6 GiB); no portable
  `dprintf`/`fprintf`/`rename`/`link`; no code execution.
- **Lab demonstration** (`sqllog-lab`, 17 checks, 12/12 runs): payload (901 o in the `aOp` of an
  8-opcode Vdbe) writes `xSqllog`/`pSqllogArg` by 4 `SetCookie` in the same window `T=&xLog`
  (+0x10/+0x18 Apple offsets), then runs **`OP_SqlExec`** (150 in Apple numbering; P4 = SQL text
  in a static buffer written by SetCookie) → `sqlite3_exec(db, text)`: every OK statement →
  `xSqllog(pArg, db, zExpanded, 1)`. Trace e1: `pArg=0x1122334455667788`, `db`=sqlite3* of the
  VACUUM, `zSql`=heap, `iStmt=1`, `sql="-- SELECT 1"`. x0 exact 64 bits (3 values tested);
  1 call per successful statement (2 → 2, 3 → 3); `CREATE TABLE` → 0 calls (read-only main).
  Budget: 22 useful slots → SQL text ≤ 27 chars (beyond: truncated text → 0 call). `OP_Halt p1=0`
  alone never reaches the reset: crash in `VdbeHalt` (savepoint vtab, rc=267, rollback on orphan
  BtCursor because payload zeroed `apCsr[0]`); `OP_SqlExec` fires the hook before the crash.
  Negative controls: `xSqllog=NULL` → 0 call; `Halt(0)` without `SqlExec` → 0 call. Limits: no
  PAC, Apple binary not executed, fixed target for all calls, no real signed target tested in lab.

---

### 2.10 Wave 19: `OP_SqlExec` SQL surface, Apple SQL surface, chained `xSqllog` targets, `aSyscall` hijack, `x2` scan; 26 Dec 2026 (static + lab)

Reports: `agents/sqlexec-surface-lab`, `agents/sql-surface-static`, `agents/xlog-sqllog-chain-lab`,
`agents/syscall-hijack-static`, `agents/x2-sites-scan`. Lab (Linux x86_64, SQLite 3.54.0, no PAC) or
static on 27.3. No device test (`d367d03`).

- **`OP_SqlExec` surface** (`sqlexec-surface-lab`, 27 checks, 46 SQL probes ≤ 27 chars, `NB_SQLEXEC` trace):
  connection seen from `OP_SqlExec`: `nVdbeActive=5`, **`openFlags=0x1` (READONLY)**,
  `attachCreate=1 attachWrite=1 defensive=0`, `autoCommit=0`. Refusals: `VACUUM INTO '/tmp/x'` and
  `VACUUM` → rc=1 **"cannot VACUUM from within a transaction"** (0 hook; the `!db->autoCommit` test
  comes before `nVdbeActive>1`); `ATTACH` of a missing file → rc=14 (flags = `db->openFlags`, no
  CREATE, even with AttachWrite/AttachCreate = 1); `CREATE TABLE`/`INSERT`/`user_version=`/
  `schema_version=`/`optimize` → rc=8 readonly; `wal_checkpoint` → rc=6; `journal_mode=WAL` → rc=1;
  `SELECT load_extension('x')` → rc=1 "not authorized". Works: `SELECT` (1 hook per statement),
  PRAGMA reads and in-memory settings, and **ATTACH of an existing SQLite DB read-only**, path from
  an expression: `ATTACH(SELECT*FROM n)AS z` (25 chars; table `n` of the forged DB holds the path) →
  rc=0 + 1 hook; row read proven in 27 chars: `ATTACH'a'AS z;SELECT*FROM q` (rc=1 "integer
  overflow" when the attached table has a row, rc=0 if empty). None of the 25 `PragTyp_FLAG` pragmas
  touches `AttachWrite`/`AttachCreate`/`LoadExtension`; no pragma calls `sqlite3_db_config`.
  Verdict: **read-only SQL** (SELECT, PRAGMA, ATTACH existing DB); no file creation/write, no table
  write, no nested VACUUM.
- **Apple SQL surface** (`sql-surface-static`): `FuncDef` table 0x1edec2888 = 177 entries, 156 unique
  names, **all vanilla 3.54.0** — no Apple SQL function; no `readfile`/`writefile`/`eval`/`zipfile`/
  `fsdir`/`sqlite_dbpage`/`dbdata`/`sqlar`. Modules auto-loaded: fts3, fts5, rtree, dbstat, bytecode +
  tables_used; lazy: json_each/json_tree, carray. **`csv` not registered** (`_sqlite3_csv_init`
  0x19e8301ac has no caller). `aPragmaName` 0x1e0d444d0 = 74 entries = 68 vanilla + **6 Apple SEE**
  (`key`, `rekey`, `hexkey`, `hexrekey`, `textkey`, `textrekey`); no pragma touches
  `AttachWrite`/`AttachCreate`/`LoadExtension`. `OMIT_LOAD_EXTENSION` (no `sqlite3_load_extension`
  export, no `load_extension` string); no `system`/`popen`/`exec*`/`posix_spawn` in the 169 stubs;
  `dlopen` only in `__sqlite3_apple_archive`. `USE_URI` enabled (`?mode=rwc`/`rw` refused on READONLY
  main: "access mode not allowed"). `PRAGMA temp_store_directory` writes the exported global
  `sqlite3_temp_directory` 0x1eba9a7d8 (random `etilqs_*` temp files, deleted at close).
  `sqlite3_file_control`: only ops 102 (4 sites) and 103 (2 sites); ops 101/104/106/107/108 have zero
  caller; `sqlite3Pragma` uses only vanilla ops 14/18.
- **Different `xSqllog` targets in one VACUUM** (`xlog-sqllog-chain-lab`, lab): the 1st hook call
  rewrites the **`xSqllog`** slot (write-8 thunk reached via `unixClose` + `aSyscall.munmap` slot, or
  via ImageIO dispatcher A) → 2nd SQL statement calls `target2(A0, db, "-- SELECT 2", 1)`: **2
  different 4-arg targets, 22 slots exact, 12/12 runs**. `D1` (dispatcher A): `fn2(X0, X1, zExpanded,
  1)` with two chosen 64-bit args, 22 slots, 12/12. `X2`: rewriting **`pSqllogArg`** → 2nd call
  `T(A0b, …)` gives a 2nd 8-byte write whose value is read in `sqlite3Config` (not chosen), 23 slots.
  `M1`: 1 `xSqllog` + 2 `xLog`→gadget→`target2` in the same VACUUM, 20 slots. 1–4 SQL statements →
  1–4 hooks (16/18/20/22 slots). A 3-target chain costs 27 slots > 22 (blocked). Static iOS estimate:
  X1/D1 20 opcodes, X1f 21, X2 22 (slot 21), M1 16 — not measured on iOS.
- **`aSyscall` hijack** (`syscall-hijack-static`): table 0x1ef3aaaa0, 29 entries (24 signed pCurrent + 5
  NULL), slot `pCurrent` = base+0x18·i+8, `P2 = 0x53a1cc…0x53a274`; 165 loads of these slots in
  `__text` (158 `blraaz` recovered). After `OP_Halt` the process dies in `sqlite3VdbeHalt`, so only
  calls triggered **inside `OP_SqlExec`** count (open 0, close 1, access 2, stat 4, fstat 5, fcntl 7,
  pread 9, pwrite 12, fchmod 14, lstat 27). Replacing `pCurrent` by another signed target yields only
  **`unlink(path)`, `rmdir(path)`, `mkdir(path, 000)`** on a chosen path (path read from the forged DB
  via `ATTACH(SELECT v FROM d)AS z`, 20-slot payload) and an `fchmod` with uncontrolled mode;
  `pread→_write/_pwrite` = EBADF (fd O_RDONLY); `fstat→_read` length/offset uncontrolled; no content
  write, no create-with-content, no exec. Lab LD_PRELOAD demo: `stat64`→`unlink` deletes `z.db`.
  backupd sandbox not testable.
- **`x2` scan** (`x2-sites-scan`): among 4 361 signed targets called as `fn(A0, db, STR, 1)` (STR =
  `zExpanded`), **none** calls a file/exec function with `x2` as path and none copies x2's content;
  x2 is only read as data. New signed targets: `0x19e832e78` = `*(u32*)(A0+0x4c) -= 1; ret 0` (4-arg
  shape, static, not lab-tested); `0x19e83e8bc` writes 24 zero bytes at `[x2]`; 38 sites of form
  `(…, …, PTR, 1)` incl. 12 libsqlite3 vtab wrappers `fn([A0+0x20], DB, fn, 1)` and 13 CFNetwork
  callbacks.
- **Not changed**: no root file write with chosen content, no code execution, no signature bypass, no
  persistence; the only new (limited) capability is path mutation (`unlink`/`rmdir`/`mkdir` as root)
  via `aSyscall` + `ATTACH` expression. Device untested (`d367d03`).

---

### 2.11 Wave 20: return-storing signed dispatcher (`fd` capture), fd reuse via `xSqllog`+`xLog`, temp-file unlink hijack, BackupAgent2 flow, `memvfs`/`memdb` VFS; 26 Dec 2026 (static + lab)

Reports: `agents/fdcap-lab`, `agents/ret-store-scan`, `agents/vtabwrappers-static`,
`agents/temp-hijack-lab`, `agents/backupd-flow-static`, `agents/activate-ext-static`. Lab (Linux
x86_64, SQLite 3.54.0, simulated XZone, "Darwin parity" build where noted) or static on 27.3. No
device test (`d367d03`).

- **Return-storing dispatcher found** (`ret-store-scan`, 4 353 targets traced): exactly one signed
  target calls `fn = [A0+0x10]` and stores the full 64-bit result at `[A0+0x20]`:
  `_ccrng_schedule_timer_notify_reseed` **0x1d5351ecc** (libcorecrypto, slot 0x1e8656958, word
  0x8010000055351ecc, `P2 = −0x161ae88`). With ImageIO `_Launch` or IOKit C: `f(X0, X1, zExpanded,
  1)` with capture of f's 64-bit return at `[A0+0x20]`. `_Launch`/`_Execute` also return the callee's
  x0 intact (they store only the bit w0==0). The 6 other non-stack return stores are irrelevant.
- **`fd` capture + reuse in one VACUUM** (`fdcap-lab`, 22 slots = 11 dwords, 5 variants × 12 runs =
  60/60, 3 negative controls, exit 0): with a lab `R` doublure (stores w0 at `[p+0x28]`) — call 1
  during `OP_SqlExec` = `R(open(path, flags))` → fd stored; then `OP_Halt p1=11 p2=2` → 2
  `sqlite3_log` → 2nd hook: `xLog = T(unixClose)` with `pLogArg = A0−0x40` → `slot(fd, pathptr,
  zMsg)` (`close`, `ftruncate`, `fchmod`, `write`), or `xLog = R` with `pLogArg = A0+0x10` →
  `fn2(fd, arg2, zMsg, 11)` with two chosen arguments (`MA_*`/`MB_*`). The all-`xSqllog` route (2
  calls, same `pSqllogArg`) does not reuse: open twice (fds 6, 7). `write(fd, buf, count≈zMsg)`:
  **partial write on Linux** = valid bytes up to the first unmapped page (`r=17 055 047` in harness;
  microbenchmark: 4096 → r=4096, 96 → 96, 1 → 1; `buf+count` beyond the address space → EFAULT, 0
  bytes; Darwin untested). `ftruncate(fd, 7)` → size 7; `fchmod(fd, 0o200)` → mode 0o200. Without fd
  capture, D1's 2 chosen args give `mkdir(path, mode)` and `unlink(path)` (19 slots), or a guessed fd
  (`fchmod(4, 0200)` on the lab VACUUM output fd 4; 18 slots). Lab fds during `OP_SqlExec`: 3=source
  RO, 4=output RW, 5=journal RW, 6=our file; iOS fds unknown. Caveat: the real `R` stores x0 at
  `[A0+0x20]` (not `[p+0x28]`); the chain with the real `R` + `_Launch` is deduced, not yet measured.
- **Apple VFS `memvfs`/`memdb`** (`vtabwrappers-static`, `activate-ext-static`): the "12 vtab
  wrappers" are 17 12-byte method stubs of two Apple **VFS** registered by default (`memvfs`
  0x1edec1b00 via `_sqlite3_os_init` 0x19e80b4ec; `memdb` 0x1edec27e0 via `sqlite3_initialize`
  0x19e791ba4); each stub does `fn([A0+0x20], db, fn, 1)` (1 chosen arg, two-level indirection),
  none stronger than ImageIO `_Launch`. Reachable by SQL via URI (USE_URI enabled): `ATTACH
  'file:…?vfs=memdb'`; `memvfs` accepts `ptr=`, `sz=`, `max=`, `freeonclose=` (memory at `ptr` read
  as a DB image, `xRead` = memcpy); lab on READONLY conn: ATTACH rc=0, write rc=8. No SQL activation
  of anything: `PRAGMA activate_extensions` only calls `sqlite3_activate_see` (SEE gate, entitlement
  `com.apple.private.sqlite.sqlite-encryption`); `sqlite3_auto_extension` returns SQLITE_MISUSE
  (0x15); `_sqlite3_csv_init` still 0 caller; `__sqlite3_apple_archive` is a C API (no SQL module).
- **Temp file left on disk with chosen content** (`temp-hijack-lab`, 34 checks): `CREATE TEMP TABLE
  t(a)` (22 chars) works in `OP_SqlExec`; no file for a small table (spill only; threshold ~2 MiB lab,
  512 KiB with Apple `DEFAULT_CACHE_SIZE=128`). `SELECT*FROM b,c ORDER BY 1` (26 chars, forged tables
  b,c) spills: SQLite creates `<tmp>/etilqs_<hex>`; hijacking `aSyscall[16]` (UNLINK, P2=0x53a22c) to
  a target returning nonzero (lab doublure 4096) makes the unlink fail: file 9 253 515 o (sort PMA,
  not a DB) remains after the SIGSEGV, 5/5 runs, distinct names; `/var/tmp` if TMPDIR absent. In
  plain C (unlink blocked), a temp DB leaves a valid 3 010 560 o SQLite file (table t, 1 row) after
  crash and after `sqlite3_close`. `PRAGMA temp_store_directory` write needs ≥ 30 chars (`=''`),
  `='/tmp'` = 34 → not reachable in 27-char SQL; default dir `sqlite3_temp_directory` →
  `$SQLITE_TMPDIR` → `$TMPDIR` → `/var/tmp`. Verdict: no chosen name/dir, no valid DB in 27-char budget.
- **BackupAgent2 flow** (`backupd-flow-static`): `toPath` = `MBTemporaryPath()` 0x10001eafc →
  `mkdtemp("/private/var/tmp/backupd-XXXXXXXXXXXXXXX")` + `mktemp("/private/var/tmp/backupd-XXXX/
  XXXXXXXXXXXXXXX")`; no host input, no `../`. After `VACUUM INTO`: `lstat`, `lchown`/`lchmod` with
  the source uid/gid/mode, protection-class copy, `sqlite3_close`,
  `removeJournalsForSQLiteFileAtPath:toPath`; then caller reopens `toPath` read-only and wraps it.
  **One conditional SQLite reopen**: `-[MBiTunesStorePlugin backingUpSQLiteFileCopyAtPath:
  temporaryPath:]` 0x1000839e4, only if source path ==
  `/var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb`: `sqlite3_open_v2(toPath, READWRITE)` +
  `sqlite3_exec("delete from kvs_value where domain not in ('com.apple.itunesstored',
  'com.apple.mobile.iTunes.store'); vacuum;")` + close (second SQL execution point if a payload
  returned cleanly; not lab-tested). On compaction error: `toPath` + journals deleted, new temp path,
  fallback `copySQLiteFileAtPath:toPath:error:`, then failure marker `kMBNotUploadedDatabaseIndexFlag`
  and MBError 9; the script retry mechanism allows at most one retry and the final retry **skips
  SQLite compaction** (`isFinalRetry`); after a crash no retry (one-shot process). Output deleted at
  `closeWithError:`; `backupd-*` dirs under `/private/var/tmp` cleaned by `-[MBPersona(Helpers)
  _removeTemporaryDirectories]` (no direct caller in BackupAgent2). A crash leaves the partial output
  in `/private/var/tmp/backupd-<rand>/<rand>` (0700 root).
- **Not changed**: no root file write with chosen content, no code execution, no signature bypass, no
  persistence. Device untested (`d367d03`).

### 2.12 Waves 21–22: real-`R` fd chain (22 opcodes), forged-trigger second execution in the RW `kvs.sqlitedb` copy; 27 Dec 2026 (lab)

Reports: `agents/realr-chain-lab`, `agents/kvs-reopen-lab`, `agents/trig2-lab`. Lab (Linux x86_64,
SQLite 3.54.0, simulated XZone) only. No device test (`d367d03`).

- **Real `R` chain** (`realr-chain-lab`, 6 variants × 12 runs = 72/72, 3 negative controls,
  `run_all.sh` exit 0): with the real `_ccrng_schedule_timer_notify_reseed` semantics
  (`fn=[A0+0x10]`, `fn(A0, db, zExpanded, 1)`, 64-bit return stored at `[A0+0x20]`) the chain works
  at lab: `xSqllog=R`, `pSqllogArg=A0`, `[A0+0x10]=S(C)` (IOKit), `[A0+0x20]=path`,
  `[A0+0x28]=S(open)`, `[A0+0x30]=flags` → `R→C→open` → `fd` captured at `[A0+0x20]`; then
  `OP_Halt p1=11 p2=2` → `xLog=T`, `pLogArg=A0−0x48` → `slot(fd, S(C), zMsg)` (`RC_T`: close,
  ftruncate, fchmod, write) or `xLog=A`, `pLogArg=A0+8`, `[A0+0x18]=S(fn2)` →
  `fn2(fd, S(open), zMsg, x3)` (`RC_A`: close, fchmod, write, pwrite). Budget: **22 opcodes iOS**
  (19 dwords, using the 8-byte SQL text `SELECT 1` as SQL and as relative path, zero terminator
  from the zero area) — **1 above the safe 21** (needs slot 21, then the usual `VdbeHalt` crash
  after the payload); separate path `c2` = 23 opcodes; `RA_T` = 24. The 21-opcode chain of
  `fdcap-lab` only held with its `R` doublure.
- **No two-chosen-argument montage** (`enum_montages.py`: 786 432 field assignments; 64 states
  capture FD; 72 second-level calls with `a0=fd`): `a1` is always `S(C)` (64 cases, `xLog=T`,
  `P=A0−0x48`) or `S(open)` (8 cases, `xLog=A`, `P=A0+8`), never a chosen constant. Reuse gives
  `fd` + one code pointer (+ `zMsg` in x2); the `write` buffer is always a code address.
- **Minimal SQL / `P2`** (`realr-chain-lab`): `SELECT 1` (8 bytes, no NUL written) = 2 dwords; no
  SQL ≤ 7 bytes triggers `xSqllog` (`ANALYZE`, `VACUUM`, `BEGIN`, `COMMIT`, `END`…: 0 hook —
  `vdbeInvokeSqllog` runs in `sqlite3VdbeReset` when `rc==OK`). Negative `P2` works end to end
  (`P2=−228` wrote a lab cell; `sqlite3BtreeUpdateMeta` `put4byte(&p1[36+4*idx])`, Apple
  `sxtw(4*P2)`). **Correction**: `xSqllog` = `T+0x10` → `P2=+4/+5`; `pSqllogArg` = `T+0x18` →
  `+6/+7`; the `P2=−0x161ae88` of `ret-store-scan` is the dsc slot address `0x1e8656958` holding
  `S(R)` (read by `dyn-read`, not written). Lab artefact: XZone placement `pBuf→aOp` depends on
  the `argv[2]/argv[3]` path length (fixed 13-char file names in `realr-chain-lab`).
- **`kvs.sqlitedb` copy and second SQL** (`kvs-reopen-lab`, 24 cases, 8/8 repeats, exit 0): the
  forged TABLE row (`CREATE TABLE IF NOT EXISTS pwn AS SELECT …`, with the placeholder view) does
  **not** survive `VACUUM INTO`: VACUUM executes its SQL on the destination and stores the
  materialized `CREATE TABLE pwn("count(*)")` while the view `pwn` is copied verbatim → invalid
  copy schema → plugin `sqlite3_exec` `rc=11 malformed database schema (pwn) - table pwn already
  exists`; no second payload. Without the placeholder view the source schema fails (`rc=11`, no
  copy). **A forged TRIGGER row** (`type='trigger'`, `CREATE TRIGGER trg_del AFTER DELETE ON
  kvs_value BEGIN INSERT INTO trg_out SELECT count(*) FROM n CROSS JOIN ty('a*') AS y CROSS JOIN
  tx('c0 : a') AS x; END`) is copied **verbatim** (no payload run during `VACUUM INTO`; `tx_data`,
  `ty_data` byte-identical) and the plugin's `delete …; vacuum;` on the RW copy fires it: overflow
  again (`beyond_block=901`), payload runs again (5 corrupted `ty_idx` Vdbe; `Halt` →
  `trg_out=(381,),(381,)`, plugin rc=0; `ResultRow` changes the count to 127). **Second execution
  point, RW connection, same root process**, only for source exactly
  `/var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb` (per `backupd-flow-static`).
- **Second execution abilities** (`trig2-lab`, 44 cases, exit 0): `OP_SqlExec` on the RW copy
  writes (`INSERT`/`UPDATE`/`DELETE`, `CREATE TABLE IF NOT EXISTS zz(a)` kept in the copy,
  `PRAGMA user_version=7`, `REINDEX`, `SELECT 1; INSERT …`); fails: `ATTACH 'x.db'` (rc=14, no
  file), `VACUUM`/`VACUUM INTO` (rc=1), `CREATE TEMP TABLE` (rc=4), `DROP TABLE` (rc=6),
  `DROP TRIGGER` (rc=1), non-idempotent `CREATE TABLE`/`INDEX` (exists on the next of 5 runs →
  rc=1); any statement error rolls back the whole DELETE (plugin rc≠0). `OP_SetCookie`: `P1=0`
  (main) works and the pivot `P2=301` works (4-byte write at `(high32(page1)|low32)+36+4*P2`,
  canary); **`P1=1`/`P1=2` crash** (no `vacuum_db` during DELETE) → on iOS the `P1=0` pivot needs
  `high32(aData)==high32(target)` (same unknown as `blueprint-root`; the dsc BSS is not in the
  heap high32). Hooks `xSqllog` (5 per `OP_SqlExec("SELECT 1")`) and `xLog` (2 per `Halt p1=11
  p2=2`) work; the full real-`R` chain works there with `P1=0`: fd=5 captured, `close(5)`,
  `fchmod(5, S(C)&0777)`. Clean end (`Halt p1=0`) → plugin rc=0, 2 Apple rows, trigger kept, 5/5;
  `Halt p1=11` → plugin rc=11, rollback, 5/5. `PRAGMA integrity_check` is `malformed inverted index
  for FTS5 table main.tx` in every case incl. the control (forged `tx`).
- **Not changed**: no code execution, no signature bypass, no root file with chosen content (the
  file created by `open` stays in backupd's cwd; the modified copy is uploaded then deleted);
  device untested (`d367d03`).

### 2.13 Wave 23: fd chain in 20 opcodes (21 with a guard) via a read-only `libsqlite3` SQL string; 27 Dec 2026 (lab)

Reports: `agents/ro-sql-lab`, `agents/ro-trig2-lab`. Lab only (Linux x86_64, SQLite 3.54.0, simulated
XZone). No device test (`d367d03`).

- **Answer: yes, the real-`R` fd chain fits in ≤ 21 opcodes.** Instead of writing the SQL text with
  `OP_SetCookie` (2 dwords), the payload uses a SQL string already present read-only in
  `libsqlite3` 27.3 (`__TEXT.__cstring`, VA = base + file offset, known from the slide /
  `fts3_tokenizer` leak; list in `agents/vdbe-rop/dsc_sql_strings.txt`) both as `OP_SqlExec.p4`
  and as the `open` path (`[A0+0x20]`). The payload then holds **no text dword**: 17 dwords
  (xSqllog 2, pSqllogArg 2, `[A0+0x10]` 2, `[A0+0x20]` 2, `[A0+0x28]` 2, `[A0+0x30]` 1, pLogArg 2,
  munmap slot 2, xLog 2) + pivot + `SqlExec` + `Halt` = **20 opcodes iOS** (instead of 22).
  Adding 1 opcode `[A0−0x30]=0xffffffff` makes `T` skip the `close(0)` → **21 opcodes**, still
  inside the safe 21 (slots 0..20).
- **Usable strings** (`ro-sql-lab`, 21 complete variants PASS, 2 negative controls, 48/48 repeats,
  exit 0): `PRAGMA user_version`, `PRAGMA page_count`, `PRAGMA schema_version`,
  `PRAGMA main.cache_size`, `PRAGMA database_list`, `SELECT 1 FROM sqlite_master LIMIT 1` (one
  `xSqllog` hook each, no side effect; `RC_T_ro` close/ftruncate/fchmod/write and `RC_A_ro`
  close/fchmod/write/pwrite; file created in `$WORK` with the exact string as name, space
  included; strings verified `r--p`). Unusable: `PRAGMA table_list` and `PRAGMA integrity_check`
  → 2 hooks (first `SELECT k, v FROM 'main'.'ty_config'`) → `R` called twice → fd overwritten with
  −1; `BEGIN EXCLUSIVE;` → 0 hook; `ROLLBACK` → 2 hooks; `PRAGMA foreign_keys=OFF;`,
  `writable_schema=ON;`, `defer_foreign_keys` → 1 hook but change connection state.
- **Second execution point (RW trigger, `ro-trig2-lab`, 34 cases, exit 0)**: without pivot, 11 of
  12 constant strings work (rc=0 over the 5 passes, 5 hooks, plugin rc=0; only
  `PRAGMA foreign_keys=OFF;` fails, plugin rc=4). With the `P1=0 P2=301` pivot active, 8/12 stay
  OK; `PRAGMA table_list`, `page_count`, `SELECT 1 FROM sqlite_master LIMIT 1`,
  `integrity_check` fail (rc=11 malformed: they read page 1 whose `aData` is redirected,
  `sqlite3_log(17)` fires `T` too early). Full real-`R` chain works with `PRAGMA user_version`
  (fd=5 captured, `close(5)`) and `PRAGMA schema_version` (`fchmod(5, S(C)&07777)`, mode
  `0o5572`), guard OK → **20 opcodes** there too.
- **Not changed**: still no two-chosen-argument montage, no code execution, no signature bypass, no
  root file with chosen content, no persistence; the Apple string offsets come from the 27.3
  dylib list (`agents/vdbe-rop`), not re-measured in this wave; Darwin untested.

### 2.14 Wave 24: universe-wide search for a chosen second argument or a fixed-length write helper — negative; 27 Dec 2026 (static)

Reports: `agents/disp2-scan`, `agents/fdwrite-scan`. Static only (43 arm64e dsc images of 27.3,
capstone + LIEF). No device test (`d367d03`).

- **Dispatcher scan** (`disp2-scan`, 4 361 portable signed targets → 1 587 indirect call sites,
  353 dispatcher rows): the 25 known gadgets come out again (C, A, R, T, G, `_Launch`, IOKit HID,
  17 vtab stubs, …); 328 new rows on 180 targets. **No new dispatcher gives three chosen
  arguments.** **One new two-chosen-argument dispatcher**: `0x19e7f6570` (libsqlite3, site
  `0x19e7f66fc`) calls `fn=[[A0+0x40]+0x28]` as `fn([A0+0x40], [A0+0x48], A0, w:[A0+0x38]&0x01787f7f, 0)`:
  new field offsets (+0x40, +0x48), but `x0` is the struct pointer `p` itself (not `fd`), guards
  read `[A0+0xc]`/`[A0+0x18]`, and it zeroes `[A0..A0+0x4f]` before the call (restored only if
  w0≠0) → cannot make `a0=fd` with a free `a1` (the `fd` sits in `[A0+0x20]`). Other new shapes:
  `0x19e912f98` `[A0+0x10]([A0+0x20], x1, x2, x3)` (a0 = the fd field, but the fn field is
  already `S(C)` in the RC montage), CF/Security sites `[[A0+X]+Y](A0, [A0+Z])`, 16 CF/SC sites
  `[A0+X]([A0+Y], x1..x3)`, Security thunks with `a1=fn`. **Wall unchanged**: `a0=fd` always comes
  with `a1` = a code pointer (`S(C)`/`S(open)`).
- **Write scan** (`fdwrite-scan`, 43 images, 24 write-family stubs, 17 146 call sites inside the
  targets, 383 shape rows): **no target of the 4 361 plays `g(fd, buf, N)`** (write `buf`=a1 to
  `fd`=a0 with a small fixed length). Only 4 write sites exist in the universe: `S(write)`
  0x19e833368 → `_write`, `S(pwrite)` 0x19e833394 → `_pwrite` (both already used, args
  `(A0,A1,A2)`), `___swrite` (needs a `FILE*` in x0, fd read at `[FILE+0x12]`) and
  `_sqlite3_config` → `_fprintf`. The 108 write-named targets (CFWriteStream, `_fileWrite`,
  `_dataWrite`, ImageIO `KTX…WriteProc`, `_finalizeWriter`, …) all need a pointer in x0 or another
  argument; the 3 constant-length shape candidates with `x0=A0, x1=A1` are comparisons or a local
  helper. Limits: stub islands of other regions are unnamed (`__auth_got` zero in the extracted
  files, no local dsc) → 5 544 anonymous calls; register tracking is approximate.
- **Consequence**: with the current primitives the SQLite chain stops at “create an empty file /
  fchmod / partial write from a code address” in backupd's cwd; a chosen-content root write needs
  another bug or another primitive. Remaining levers: another memory-corruption bug in the 27.3
  fork, or the kernel/SPTM/CoreTrust track (IA 3).

### 2.15 Wave 25: four remaining memory-corruption bugs of the 27.3 fork — three closed for the chain, one new heap leak (CVE-2026-154742 via forged trigger in VACUUM); 27 Dec 2026 (lab + static)

Reports: `agents/rtree-119378`, `agents/fts3-119372`, `agents/fts5-154742`, `agents/uaf-reuse-lab`.
Lab only (Linux x86_64, SQLite 3.53.0 / 3.54.0 / 3.55.0) or static on `libsqlite3.dylib` 27.3
(`9e269802…`). No device test (`d367d03`).

- **CVE-2026-154742 — FTS5 secure-delete over-read (fix `89c3edfb3a`, 16 Dec 2026, after 3.55.0):
  a new SQL-readable heap leak** (`fts5-154742`, `run_all.sh` exit 0). The forum PoC (delete +
  reinsert while an `fts5vocab` scan advances the hash; `fts5SegIterNext` leaves
  `pIndex->bDelete` set) gives `READ of size 130` after a 136-byte hash entry
  (`sqlite3Fts5HashWrite`) in `memcpy` ← `fts5FlushOneHash` on 3.54.0 and 3.55.0 ASan. Without
  ASan (3.55.0), the `%_data` block `274877906945` (**411 bytes**) carries the 130 recycled heap
  bytes (pointer-like values, e.g. `0x61A90D024648`; `0x623D1493D078`… in the trigger run) and is
  **SQL-readable**. Reached without smuggled SELECT through the `agents/dml-triggers` forged-trigger
  mount: `VACUUM main INTO` on READONLY `main`, trigger created in `vacuum_db`, `exfil` table of
  `main` filled from `v_data` → 3.53.0/3.54.0/3.55.0 ASan `READ of size 130` in `fts5FlushOneHash`
  ← `fts5SpecialInsert` ← `sqlite3RunVacuum`; 3.55.0 non-ASan: **VACUUM rc=0, output DB valid,
  `exfil` = the 411-byte block**. Static 27.3: fix **ABSENT** (`fts5SegIterNext` 0x19e90250c and
  `fts5SegIterNext_None` 0x19e90215c never zero `bDelete` at `[x21/x20,#0x30]` in the hash-scan
  branch; control `fts5SegIterHashInit` 0x19e8fa258 has `str wzr,[x20,#0x30]` at 0x19e8fa680).
  **Verdict: a leak channel (411 heap bytes per run into the compacted output), not an escalation**
  (no write, no free control); on iOS the recycled block could hold code/dsc pointers (not shown).
- **CVE-2026-119378 — R-Tree `nodeWrite` UAF (fix `d21bd37c`, 24 Sep 2026): closed** (`rtree-119378`,
  10 pass). Reproduced on 3.53.0 ASan (upstream `rtreeI.test` 2.0–2.2: root full + `RAISE(IGNORE)`
  trigger on `%_node` + fresh connection + split): `heap-use-after-free READ of size 8` in
  `nodeHashLookup`; 3.54.0/3.55.0 → `malformed`. Freed: the two `RtreeNode` of the split
  (**860 o** 1D / **1268 o** 2D) with `iNode=0` still linked in bucket 0 of `aHash`.
  Static 27.3: fix **ABSENT** (`nodeWrite` 0x19e91cbe0 stores `pNode->iNode` and hashes without a
  zero test; `nodeRelease` 0x19e91ca64, `nodeAcquire` 0x19e91d114, `SplitNode` 0x19e91ebdc).
  Reach: first execution point **no** (trigger body `INSERT INTO x` resolves to READONLY `main.x`:
  `no such table: main.x_rowid`); second execution point (RW `kvs.sqlitedb` copy) **yes in lab**
  (vtab row + forged triggers copied verbatim, the plugin `DELETE` fires the split → same ASan UAF;
  3.53 non-ASan SIGSEGV) — but only if `Defensive` is off on the plugin connection (with it on:
  `cannot create triggers on shadow tables`). No attacker allocation between free and re-read; under
  the team's XZone model `iNode` is zeroed → clean `SQLITE_CORRUPT_VTAB`. **Verdict: DoS at best.**
- **CVE-2026-119372 — FTS3/FTS4 `snippet()` UAF (fix `a87bd24`, 17 Aug 2026): closed**
  (`fts3-119372`, exit 0). Reproduced on 3.53.0 ASan (vendors' 3-line repro
  `… MATCH '"a" OR "" bbb NEAR 0 NEAR 1'`): `heap-use-after-free READ of size 1` in
  `fts3SnippetAdvance` ← `fts3BestSnippet` ← `sqlite3Fts3Snippet`; 3.54.0/3.55.0 clean. Also
  reached through `VACUUM main INTO` on a fresh READONLY connection (forged `sqlite_schema` row
  with the `snippet()` SELECT, 104 chars; the 27-char budget is only for the opcode chain).
  Freed object: a root-only `Fts3SegReader` (179 o); the re-read bytes are only position deltas
  (highlight mask); no heap text in the output, no reuse of the block in the window (2 allocs,
  56 and 24 o), no write. Static 27.3: fix **ABSENT** (`fts3SnippetFunc` 0x19e8dd500 has a single
  `fts3ExprIterate2` call with the caching callback at 0x19e8ddba8). **Verdict: read-only, no gain.**
  Annex: bug 49 (`d829805113`, FTS3 NEAR 1-byte WRITE) does **not** apply to plain 3.53.0 (needs
  the 12 Jun 2026 negative-delta guard `85afd8e291`; overflows on 3.54.0/3.55.0) — whether Apple
  back-ported that guard is **not checked** (lead: if yes, open in 27.3).
- **Controlled copy/free from the two known UAFs: closed** (`uaf-reuse-lab`, exit 0). Bug 28
  (VACUUM + forged trigger → `Btree` 72 o / `BtShared` 152 o UAF): between the free in
  `sqlite3RunVacuum` and the re-read in `sqlite3BtreeCloseCursor` there are **0 SQLite allocations**
  (A=0, R=0, 46 frees; same with a FTS5 or FTS4 vtab in the transaction), so nothing can reclaim the
  block; under the XZone model `BtShared.pCursor=0` → `pPrev->pNext` at address **0x28** → SIGSEGV
  (the iPhone crash of duper-cves). `e6289517ea` (autoindex name collision → `Index` 176 o UAF at
  schema load): `sqlite3OomFault` runs **before** the free (`mallocFailed=1`, lookaside off) → A=0,
  R=0; zeroed name → `out of memory (7)`, no crash, no leak. **Neither gives a chosen pointer.**
- **FTS3/4 `8a7ca3df4f` (19 Dec 2026, bug 23): DoS only** (`fts5-154742` part B). 3.53.0 ASan:
  `WRITE of size 2147483362` (≈2 GiB) in `memcpy` ← `fts3SegWriterAdd` ← `fts3SegmentMerge` from
  `INSERT INTO t(a) VALUES('0')` on a forged FTS4 DB of ~2.15 GB (block B declared `0x7FFFFEEB`,
  `nDoclist 0x7FFFFFF0`, `nReq` int32 overflow); non-ASan SIGSEGV; 3.53.0 + upstream guard
  (`8a7ca3d`) → `malformed`. Needs a 2.15 GB crafted backup and an unconditional 2 GiB `memcpy`;
  trigger/VACUUM mount and 27.3 static status **not tested** (agent interrupted by a runner restart).
- **Not changed**: no code execution, no signature bypass, no root file with chosen content, no
  persistence. **Next**: (1) test whether the 130-byte over-read can be steered to leak a code/dsc
  pointer (heap content on iOS unknown); (2) check `fts3PutDeltaVarint`'s 12 Jun guard in 27.3
  (bug 49 lead); (3) the kernel/SPTM/CoreTrust track stays with IA 3.

### 2.16 Wave 26: bug 49 (FTS3/FTS4 NEAR) is OPEN in 27.3 — a controlled heap overflow (up to 60 KB+) from a read-only MATCH; leak steering, five December hardening fixes and the docsize over-read closed; 28 Dec 2026 (lab + static)

Reports: `agents/bug49-273`, `agents/leak154742-steer`, `agents/schema-harden-2612`,
`agents/docsize-2712`. Lab only (Linux x86_64, SQLite 3.53.0 / 3.54.0 / 3.55.0) or static on
`libsqlite3.dylib` 27.3 (`9e269802…`). No device test (`d367d03`).

- **Bug 49 (`d829805113`, 18 Dec 2026, FTS3/FTS4 NEAR): OPEN in 27.3 — a new controlled heap
  overflow** (`bug49-273`, `run_all.sh` exit 0, 23 checks). Static: the 12 Jun 2026 guard
  (`85afd8e291`, negative delta refused in `fts3PutDeltaVarint`) **is present** in 27.3, inlined at
  both sites: `fts3PoslistMerge` 0x19e8d1ba8 (`0x19e8d1e5c subs x12,x8,x11 ; 0x19e8d1e60 b.mi
  #0x19e8d1ea0` → `mov x8,x11`) and `fts3PoslistPhraseMerge` 0x19e8d2158 (0x19e8d2400/0x19e8d2404
  → 0x19e8d242c) — Apple back-ported part of the **June** batch too, beyond the 11 May batch.
  The 18 Dec fix (`pEnd` bounds + `pRc`) is **ABSENT** (`fts3PoslistMerge` called at 0x19e8d510c
  with 3 args; `fts3EvalNearTrim` 0x19e8d5054 with 5 args; other addresses: module fts3 0x1e4154728,
  xNext 0x19e8c7e20, `fts3EvalNextRow` 0x19e8d2b58, `fts3EvalTestExpr` 0x19e8d419c). So 27.3 is in
  the same state as 3.54.0/3.55.0, where the PoC overflows (3.53.0 and 3.54.0-without-guard are
  inert: the guard is the trigger). Lab: upstream test 2.1 → `WRITE of size 1` after a 64-byte
  region; upstream test 2.2 → **`WRITE of size 323`** after a 368-byte region (`memcpy` ←
  `fts3ColumnlistCopy` ← `fts3PoslistMerge` ← `fts3PoslistNearMerge`/`fts3EvalNearTrim` ←
  `fts3EvalNearTest` ← `fts3FilterMethod`; buffer from `fts3TermSelectMerge`). **Size steered by the
  forged root**: N=1000 → `WRITE of size 1023` after 1064; N=8000 → 8023/8064; N=16000 →
  16023/16064; N=60000 → 60023/60064 (buffer = N+68, copy = N+23, ≈ N−4 bytes out of bounds).
  Content: FTS3 var-ints re-encoded from the attacker's position lists (`fts3PoslistPhraseMerge`
  → `aTmp`, then `fts3ColumnlistCopy` copies from `aTmp+7`): var-int limits — no 0x00 byte, 0x01
  only as last byte of a multi-byte var-int, ≥ 0x80 = continuation; wide range of patterns
  reachable. Non-ASan: `munmap_chunk(): invalid pointer` (rc=134). Reach: (a) plain
  `SELECT rowid FROM t2 WHERE t2 MATCH 'aa* NEAR bb*'` on a fresh READONLY connection, FTS4 or
  FTS3; (b) `VACUUM main INTO` READONLY with the smuggled schema row → WRITE 323 in `execSql` ←
  `sqlite3RunVacuum`. **Verdict: new write primitive — same family as `fce5d43893` (FTS5, 2056 o)
  but another function, another trigger, adjustable size; the exploitation (neighbour choice,
  XZone) is not studied yet.**
- **CVE-2026-154742 leak steering** (`leak154742-steer`, exit 0): the 130 bytes come from an
  `Fts5HashEntry` (128 o, `nData=59`) desynchronised by the delete/reinsert pair: the position
  var-int `82 00` (=256) of the last `aa` at iPos 254 is read as a size → `nPos=128`, `nCopy=130`,
  copy from `entry+57` = 2 o (var-int) + 69 o inside the 128-byte allocation + **59 o past it**.
  glibc: the next object is a live 48-byte SQLite allocation (heap pointers); under the XZone
  model the 69 o are zeros and the first 16 bytes of the neighbour 128-byte block = free-list link
  (heap pointer) + cookie. **Length steerable**: blocks of 179 / 411 / 795 / 1563 / 6175 / 13 544 /
  30 061 / 64 139 bytes for n_x = 100 / 253 / 509 / 1021 / 4093 / 9000 / 20000 / 40000; repeated
  per row of `src` (each row → a new segment in `exfil`). Content: heap pointers only, **no
  code/dsc pointer in any run**; the iOS bin 128 holds `Fts5HashEntry` (128) and `Table` (120)
  objects (heap pointers only) or a free block. **Verdict: useful but modest channel — a complement
  to `bytecode()`/`dyn-read`, not a replacement (no slide).**
- **Five December hardening fixes: closed** (`schema-harden-2612`, exit 0, 41 checks).
  `5f020403f0` (FTS4 `content=<vtab>` column names, 22 Dec): reproduced, fix absent in 27.3,
  but only under `trusted_schema=0` → inert for backupd (default ON), authorisation bypass, no
  memory corruption. `b44d57ea37` (R-Tree shadow vtabs / `sqlite_stat1` read under the schema
  rules, 22 Dec): reproduced; fix absent in 27.3 (`rtreeCheckPrepare` 0x19e918afc → 0x80;
  `getIntFromStmt` site 0x19e91bcfc → 0x80; `rtreeQueryStat1` 0x19e91c0c8 → 0x80; control
  statements 0x85); under `trusted_schema=1` (backupd) a `%_node` vtab is accepted and
  `iNodeSize` = `length(data)` (measured 1000/100000), but `sqlite3_blob_open` then refuses the
  vtab (`no such table: main.r1_node`) → no primitive (lead). `7e4e637d65` already studied
  (`rank-directonly`). `75f378385c` (deferred schema reset) not applicable: `bPendingSchemaReset`
  / `sqlite3VdbeSchemaInUse` do not exist in 3.53.0/3.54.0 (only 3.55.0). `029446353f` (page
  0xFFFFFFFE, 19 Dec): reproduced (hot journal 512 o or forged `-wal` 568 o, sparse 2 TB file; the
  scan returns 135 rows of `t`, nRow=137; no ASan error, logical corruption), 3.55.0 too; **not
  reachable** (needs a commit on the forged-size DB; `main` READONLY → rc=8; `VACUUM main INTO`
  READONLY on the sparse DB = rc=0, nothing triggered); 27.3 static not disassembled.
- **Bug `251a6ce62e` (27 Dec 2026, FTS5 `%_docsize` truncated var-int): closed** (`docsize-2712`,
  exit 0). Reproduced on 3.53.0/3.54.0/3.55.0 ASan: `READ of size 1` after a 1216-byte region,
  `sqlite3Fts5GetVarint32` ← `fts5StorageDecodeSizeArray` ← `sqlite3Fts5StorageDocsize` ←
  `fts5ApiColumnSize` ← `fts5Bm25Function` (135-column FTS5 table, `t_docsize` replaced by a
  view). Scope: 1 to 8 bytes out of the record (up to a 9-byte var-int; guard allocator: 1 byte if
  bit 7 clear, 7–8 bytes if set; value = low 31 bits, 18/18 matching a Python var-int model).
  **No SQL-visible leak**: only `bm25` and `snippet` call `xColumnSize` and both propagate the
  error (267 → malformed); the cached value is observable only with a custom auxiliary function
  (`xCreateFunction`) that calls `xColumnSize` twice (`rc1=267 n1=56 | rc2=0 n2=56` before the fix;
  `rc1=267 | rc2=267` after) — not in Apple's SQL surface. Reachable via smuggled schema row in
  `VACUUM main INTO` (same READ 1; non-ASan `VACUUM` rc=11); forged-trigger path refused (`cannot
  reference objects in database main`). Static 27.3: fix **ABSENT** (`sqlite3Fts5StorageDocsize`
  0x19e9090d8..0x19e909290, 110 insn, decoder inlined; no `aBlob[nBlob-1] & 0x80` test between
  0x19e9091a4 and 0x19e9091d4; `sFts5Api` 0x1e41549c0, `xColumnSize` 0x19e906860). **Verdict: no
  primitive.**
- **Not changed**: no code execution, no signature bypass, no root file with chosen content, no
  persistence. **New brick on the write side**: bug 49 (heap overflow, adjustable size up to
  60 KB+, var-int-constrained content, plain read-only MATCH or smuggled VACUUM row). **Next**:
  (1) study bug 49 for the chain — which XZone bin the `nDoclist+11` buffer lands in, can the
  overflow reach a useful neighbour as `fce5-aop` did (1000-byte `aOp` of `ty_idx`), can it be
  combined with the VDBE opcode injection; (2) the June batch: `85afd8e291` was back-ported, so
  re-check the other June fixes the same way; (3) kernel/SPTM/CoreTrust track: IA 3.

### 2.17 Wave 27: bug 49 (FTS3/FTS4 NEAR) is absorbed by its sibling buffer under XZone and cannot encode an opcode slot; June 2026 branch fixes all present in 27.3 (one trunk-only weak OOB read absent); public watch — CVE-2026-145459 reproductions (23 Dec, VM only), Terminus public (27.0–27.2.1), no TrollStore; 28 Dec 2026 (lab + static + web)

Reports: `agents/bug49-codec`, `agents/bug49-xzone`, `agents/june-batch`, `agents/web-watch-2612`.
Lab only (Linux x86_64, SQLite 3.54.0, simulated XZone), static on `libsqlite3.dylib` 27.3
(`9e269802…`) or public web sources. No device test (`d367d03`).

- **Bug 49 under XZone: the overflow lands in its own sibling buffer, never a live neighbour**
  (`bug49-xzone`, `run_all.sh` exit 0, 15 checks). In the VACUUM-smuggled setup (`VACUUM main
  INTO` READONLY; ASan 3.54.0: `WRITE of size 323` in `fts3ColumnlistCopy` ← `sqlite3RunVacuum`)
  and in plain `MATCH`, the `aaOutput[0]` buffer of term `aa` (`req = ROUND8(N+54)`, bins 384…
  65536) is immediately followed at the overflowing `memcpy` by: the 2nd `aaOutput[0]` buffer
  (`bb`, next block of the same chunk) in 260 of 320 boundary runs, a fresh block (48) or a
  free small block (12) — **never another live object (0/320)**; same for mixed sizes, 3-term
  NEAR, CROSS JOIN loops (LIFO block swap) and plain MATCH. Live `aOp` arrays of the same bin
  exist (2000 o for the cached `SELECT … FROM t2_segdir`, 4000 o for the smuggled `CREATE TABLE
  … AS SELECT …`) but are always *before* `aaOut1` (FTS3 prepares its statements in phase 1
  before loading doclists; nothing is allocated in that bin between `aaOut1` and the copy except
  `aaOut2`). After the overflow, VACUUM `rc=0`, result unchanged (the corrupted `bb` list is
  never re-parsed: EOF + `memset`). Formulas: `off = N+33`, `len = N+23`, `end = 2N+56`, never
  more than the next block. **Verdict: no path to an `aOp`/`Vdbe` through bug 49.**
- **Bug 49 content: a column-list of canonical FTS3 var-ints; one-slot prefix swap at best**
  (`bug49-codec`, exit 0, 14 checks). The copied stream is a column-list of `aTmp`: canonical
  FTS3 var-ints of value ≥ 2; `0x00` is impossible before the terminator (a zero delta writes
  `0x00` and truncates the copy); `0x01` = delta 1 or end of a multi-byte var-int, read as a
  column marker (`POS_COLUMN`). `encode_target(T)`: any byte string in the "window" language
  (no `0x00`, var-int ends ≤ 10 o, `0x01` only at the end of a multi-byte var-int or at `T[0]`)
  is written at the start of the neighbour, followed by `0x00` (`POS_END`) — 500/500 random
  targets in the model, up to 800 o, validated under ASan in memory and through `VACUUM main
  INTO` READONLY (first byte past the buffer = `T[0]`). Alignment: `R = 25 + lv0 + lc + |S|`,
  `dst = 3 + lv0 + 2·lc + |S|`, overflow = `|S| + lc − 21`; parity via `v0` (102 → even, 150 →
  odd), `dst mod 8` steerable. **VdbeOp:** a full 40-byte slot whose bytes are all non-zero is
  encodable only for `Noop`/`Explain`; any useful opcode (Halt, SetCookie, Integer, …) gets
  `p1..p3` ≥ `0x01010101` or an incoherent `p5`/`p4` → crash. Bug 49 therefore cannot redo the
  `fce5-aop` program: it gives an **opcode swap by a 1–2 byte prefix** (e.g. `T=0x48` on an
  `OP_Init` slot with p1=0 → clean Halt; `T=bd 7f` = Noop; Apple opcodes ≥ 128 via 2 bytes:
  SqlExec=150, Insert=130…), whose effect depends on the neighbour program (and no useful
  neighbour exists, see above). **Verdict: weak.**
- **June 2026 SQLite fixes: the branch-3.53 batch is present in 27.3; one trunk-only OOB read
  absent** (`june-batch`, exit 0, 16 checks). 11 fixes of `branch-3.53` (3 Jun → 28 Jun 2026)
  verified present: `85afd8e291` (FTS3 NEAR, 0x19e8d1e5c/0x19e8d2400), `bbaad09b3d` (FTS3
  `fts3EvalDeferredPhrase`, 2·nPoslist+8, 0x19e8d4a1c), `833d058ee3` (FTS5 `fts5SegIterNextInit`,
  0x19e8f81ec), `e583a723fa` (FTS5 `fts5PoslistFilterCallback` 9-o bound, 0x19e90592c),
  `8427cac764` (FTS5 `fts5DoSecureDelete`, 0x19e8fd75c), `a6eb055c35` (FTS5 `snippet()` clamp 64,
  0x19e90f2d4), `4e875ae5c3` (RTree `nodeAcquire` iNode≤0, 0x19e91d288), `27f80408b8` (RTree
  iDepth≥40, 0x19e91d47c), `a9cea5b555` (`sqlite3ParseUri` 64-bit strlen, 0x19e8a0664),
  `38430aa5ed` (views depth, string 0x19e93e2a7), `b22709dcb3` (triggers depth, 0x19e93f0b9) —
  no branch fix found absent (13 core items untriaged, priority `6826c17021` btree index cells).
  One **trunk-only** June fix is **ABSENT**: `9d0e394080` (1 Jun, `fts5DlidxLvlPrev` 0x19e8f474c:
  the `while( a[ii]==0 )` loop 0x19e8f47cc–0x19e8f47d8 has no `nn` bound) → **heap OOB read**
  on a corrupt FTS5 doclist-index (`ORDER BY rowid DESC`), but after `GetVarint` the
  `if( ii>=iOff ) break;` exits before any use → read-only, no leak/write demonstrated (ASan
  READ 1, possible crash). A second trunk-only fix (`79dc1949b2`, FTS3 `matchinfo` 64-bit) was
  not located. **Verdict: June batch closed; `fts5DlidxLvlPrev` is a weak probe, not a brick.**
- **Public watch (23–28 Dec 2026)** (`web-watch-2612`, exit 0; 74 unique URLs). **No public
  jailbreak or TrollStore for 27.3 / A15**; no 27.4 beta 2, no 27.3.2; 27.2.1 no longer signed
  (21 Dec). **Terminus** (Revealer Project): source public 25 Dec, kernel read/write through the
  ANE for **iOS 27.0–27.2.1 only** (fixed in 27.3), exact device/build pairs; PR #18 adds an
  iPhone 13 Pro Max / A15 on 27.0.1 only; no SPTM bypass for A14+. **Calif**, « AirDrop Me If
  You Can » (24 Dec): 0-click 5-step chain demonstrated on an iPhone 18 Pro **27.3**, first
  step = CVE-2026-114015 (boringssl, fixed in 27.3.1); steps 3–5 (PDF, sandbox escape, kernel)
  are **private**. **CVE-2026-145459 public reproductions** (23–24 Dec, `acheong08/CVE-2026-145459`,
  `tc4dy/…-Toolkit`), **on a VM only** (vphone, iPhone14,6, **27.2.1** 24B156): DB in
  `Library/SMS/Attachments/…` → BackupAgent2 → VACUUM → planted `sqlite_schema` rows
  (`type='index'`, `rootpage=0`, SQL `CREATE TRIGGER`) → FTS5 `fts5MergePrefixLists` **57-byte
  overflow after a 512-byte buffer** → overwrite of a **640-byte `aColName` `Mem` array** →
  `Mem.xDel = paci0(dlopen)` → `dlopen` of an ad-hoc dylib → constructor in BackupAgent2 root
  (uid=0); authors state: not tested on a real iPhone, a stock iPhone would refuse the ad-hoc
  dylib (AMFI), the VM accepts the `paci0` and the dylib; fix cited = SQLite `17ca6256` (1 Dec
  2026). TrollStore: PR #967 still open, the `TrollStore27` fork is unreliable (old
  CVE-2023-41991). hotd0g unchanged; GestaltX 1.2.4 works again on 27.3.1 (MobileGestalt token,
  no persistent unsigned app install). Also public 1 Dec SQLite report (D. Maier, 9 corruption
  issues under `DEFENSIVE=ON`, issue 1 = `fts5MergePrefixLists` nTail negative) — not yet
  checked against 27.3.
- **Not changed**: no code execution, no signature bypass, no root file with chosen content, no
  persistence. **Next**: (1) check the 1 Dec 2026 SQLite batch (`17ca6256` and the 9 items)
  against 27.3 — if `fts5MergePrefixLists` nTail negative is absent, the public 57-byte
  overflow path is available in lab too; (2) read the public repos (`REPRODUCTION.md`,
  `WEAPONIZATION.md`, `artifacts/`): `type='index'` trigger smuggling, 512-byte buffer /
  `aColName` neighbour, `Mem.xDel` call under PAC; re-test in lab; (3) note what is VM-only
  (AMFI ad-hoc dylib, `paci0` computed offline, fixed addresses) — on stock, a copyable signed pointer (universe) would be needed.

### 2.18 Wave 28: the whole 1 Dec 2026 SQLite batch is absent from 27.3 — `17ca6256` (FTS5 `fts5MergePrefixLists`, nTail negative), the overflow of the public CVE-2026-145459 proof, is open on 27.3; public chain read and re-tested in lab; `Mem.xDel` needs a copyable paci0 slot (no dlopen); root in BackupAgent2 still cannot install or persist code; 28 Dec 2026 (lab + static + web)

Reports: `agents/batch-0112`, `agents/pub145459-read`, `agents/pub145459-lab`, `agents/memxdel-273`,
`agents/postroot-trollstore`. Lab (Linux x86_64, SQLite 3.54.0/3.55.0 + ASan, simulated XZone),
static on `libsqlite3.dylib` 27.3 (`9e269802…`) and 27.3 binaries, public docs. No device test
(`d367d03`).

- **1 Dec 2026 SQLite batch: all 9 items ABSENT from 27.3** (`batch-0112`, `run_all.sh` exit 0, 12
  static + 16 lab checks). The public report « Eight heap corruption issues on malformed
  databases under DEFENSIVE=ON » (D. Maier, sqlite.org/bugs/info/2026-12-01T10:50:37Z; issues
  1–8 + note 7B) was fixed on **trunk only** (in 3.55.0, 7 Dec 2026); branch-3.53 (which Apple
  backports) has none of it (3 commits since 20 Nov). In 27.3: Issue 1 `fts5MergePrefixLists`
  0x19e90345c (`0x19e903e30 sub w25,w8,w9` … no sign test on `w25`), Issue 2
  `fts5IterSetOutputs_Full` 0x19e905174 (growth = nPos, no +8/memset), Issue 3
  `fts5PoslistFilterCallback` 0x19e9057c8 (no `i>nChunk`), Issue 4 `fts5PoslistOffsetsCallback`
  0x19e905abc (32-bit), Issue 5 `fts3EvalTestExpr` 0x19e8d4a1c (`nPoslist*2+8`), Issue 6A/6B
  `fts3PoslistMerge` 0x19e8d1ba8 / `fts3PoslistPhraseMerge` 0x19e8d2158, Issue 7 `rtreeInsertCell`
  0x19e91ebdc + `rtreeUpdate` 0x19e91ab18, Issue 8 `sqlite_drop_column` 0x1edec4778 (`funcFlags`
  0x00840801, no DIRECT). GitHub `17ca62567f73` = fossil `1a6e282e6c` = **Issue 1**. Lab ASan
  3.54.0: all 8 PoCs fire (WRITE 1–6 o; UAF READ 4 o in `nodeRelease`; OOB READ 8 o in
  `dropColumnFunc`), none on 3.55.0. Issues 1–6 are SELECT-only reachable through `VACUUM main
  INTO` READONLY; 7/8 need DML. A second 1 Dec report (11:02, 6 issues incl. a
  `bytecode()`/`tables_used()` UAF) and 2 patches are not yet checked.
- **Public CVE-2026-145459 chain read and re-tested** (`pub145459-read`, exit 0, 17 checks;
  `pub145459-lab`, exit 0, 17 checks). Repos `acheong08/CVE-2026-145459` (commit `16e091bb…`)
  and `tc4dy/…-Toolkit` (`b890d517…`): a 1.33 MB DB `db_final_dlopen.db` (sha256 `0a5a1209…`)
  with forged `type='index'`, `rootpage=0`, `CREATE TRIGGER p1/p2` rows → BackupAgent2 →
  `VACUUM INTO` → the FTS5 `17ca6256` bug (`nTail=-5`; `out` 512 o → 3 `memcpy` → `out.n=569`,
  57 o past the block) → 57 bytes into a 640-o `aColName` `Mem` array → `Mem.xDel =
  paci0(dlopen)` → dylib ad-hoc → root on a 27.2.1 **VM**. Mechanism confirmed in 3.54.0 source:
  `sqlite3RunVacuum` runs `SELECT sql … WHERE type='table' AND rootpage>0`, then `type='index'`
  → the trigger is created in `vacuum_db` and fires in the `INSERT INTO vacuum_db.x SELECT *
  FROM main.x` copy (with `type='trigger'` it does not fire). Lab 3.54.0: the public DB opens
  only through the VACUUM READONLY flow (`malformed database schema (p1)` on a normal open);
  ASan `WRITE of size 4` after a 520-o region (`memcpy` ← `fts5MergePrefixLists` ← `execSql` ←
  `sqlite3RunVacuum`); non-ASan glibc SIGABRT (rc=134). Under the XZone model the neighbour of
  `out` (512 o) was a fresh block here: the `aColName` adjacency and the `Mem.xDel` call were
  **not reproduced** (BackupAgent2 heap geometry not modelled). VM-only: `paci0(dlopen)`
  (computed by a VM helper), ad-hoc dylib accepted (AMFI refuses on stock), fixed 27.2.1
  addresses.
- **`Mem.xDel` on 27.3: copyable paci0 slots work, no dlopen** (`memxdel-273`, exit 0). `Mem` =
  **64 o** in 27.3 (vanilla 56): same offsets (`z=+8, flags=+0x14, db=+0x18, zMalloc=+0x28,
  xDel=+0x30`) + Apple tail byte `+0x38`; `aColName = (nResColumn×5)<<6` (`sqlite3VdbeSetNumCols`
  0x19e7bdc74) → 2 columns = the 640-o class. Two `xDel(Mem.z)` sites: `sqlite3VdbeMemGrow`
  0x19e7bde10 → 0x19e7bdf7c `blraaz x8`; release helper 0x19e845974 → **0x19e845a48 `blraaz
  x8`** (x0 = `[Mem+8]`; byte `[Mem+0x38]` must be 0). `blraaz` = IA key, modifier 0 → any
  `paci0`; the 5 440 portable slots qualify (incl. 24 `aSyscall`: `unlink` slot 0x1ef3aac28 →
  0x23fd89490, `rmdir`, `mkdir`, `access`, `open` wrapper 0x19e8332ec). Effect `fn(z)`:
  `unlink(z)`, `rmdir(z)`, `mkdir(z, x1)`, `open(z, x1, x2)` (fd lost), `write` EBADF; no
  `dlopen`/execve/system/posix_spawn/mprotect/rename/setxattr. **Verdict: same class as our
  `xLog`/`R`/`A` `fn(arg)` — not better; its interest is a simpler entry (a 57-o overflow
  writes `flags=0x1000`, `xDel`, `z` directly without an opcode program), but no stock code
  execution (`paci0(dlopen)` impossible, ad-hoc dylib refused).**
- **Root in BackupAgent2 still gives no TrollStore or code persistence** (`postroot-trollstore`,
  exit 0, 30 checks; extracts `installd`, `libmis.dylib`, `MobileInstallation`,
  `InstalledContentLibrary`, `MobileContainerManager` 27.3). Installation signature check:
  `installd` → `MIInstallableBundle _validateBundle:…` → `MIExecutableBundle
  codeSigningInfoByValidatingResources:…` → `MICodeSigningVerifier` (0x1abc61bd4 /
  0x1abc622e0) → `MISValidateSignatureAndCopyInfo` (`libmis`, `SecStaticCodeCheckValidityWithErrors`
  + profile) → `ApplicationVerificationFailed`; AMFI/CoreTrust rechecks at launch. BackupAgent2
  entitlements: `mobileinstall.allowedSPI` = 11 operations (Install, InstallForLaunchServices,
  …), `rootless.install`, 7 storage classes, `canmaplsdatabase`, `mis.profiles.write`; **no**
  `InstallCoordination.allowed` (backupd only), `platform-application`, `no-sandbox`,
  `dynamic-codesigning`, `get-task-allow`, `cs.debugger`, `amfi.*`. `MobileInstallationInstallForLaunchServices`
  does not exist in 27.3; `lsd` refuses `registerApplicationDictionary:` (error 181, TrollStore
  PR #967). The only tolerances (`codeSigningEnforcementIsDisabled` via AMFI boot-arg + internal
  pref, `allowAdhocSigning`, `MITestManager` test mode) cannot be enabled by BackupAgent2. Only
  real persistent capacity: `trustd-private` → `TrustStore.sqlite3` (admin TLS root store,
  data-only; effect not measured). **Verdict: no credible root-BackupAgent2 → TrollStore path
  without a CoreTrust/AMFI or kernel bypass.**
- **Not changed**: no code execution, no signature bypass, no root file with chosen content, no
  persistence; no public jailbreak/TrollStore for 27.3/A15. **Next**: (1) check the second 1 Dec
  report (11:02, 6 issues incl. `bytecode()`/`tables_used()` UAF) and its 2 patches against 27.3;
  (2) evaluate the strongest absent 1 Dec items for the chain (Issue 2 `fts5IterSetOutputs_Full`
  +8/memset, Issue 4 `detail=column`, Issue 5/6 FTS3 ranges) — do they give a leak or a cleaner
  write? (3) lab: try `17ca6256`/`aColName` with a copied `paci0` slot (`fn(z)` →
  `open`/`unlink` on a chosen string) in the XZone harness, and the heap geometry needed to put
  `aColName` after `out`.

### 2.19 Wave 29: second 1 Dec 2026 SQLite report (6 memory issues, incl. `bytecode()`/`tables_used()`) absent from 27.3 — `vtab:%p` leak unaffected; 1 Dec Issues 3–4 are big steered writes (996–4 068 o / 2 356–9 504 o) that hit a live VDBE `aOp` array under XZone; the public `aColName` route demonstrated in lab (57-o overflow → `Mem.xDel` with a copyable pointer and a chosen `Mem.z` → `fn(z)`); a corrupted `aColName` `Mem` gives an **arbitrary free** (`szMalloc`/`zMalloc`); 28 Dec 2026 (lab + static + web)

Reports: `agents/report-1102`, `agents/nday-0112-prims`, `agents/acolname-lab`,
`agents/memxdel-lab` (each `run_all.sh` exit 0, re-run by IA 1: 24 checks / 42 / 18 / 12 steps
+ 60 static). Lab (Linux x86_64, SQLite 3.54.0 = Apple fork source, 3.55.0 + ASan, simulated
XZone), static `libsqlite3` 27.3 (`9e269802…`). No device test (`d367d03`).

- **Second 1 Dec 2026 report (« Six memory-safety issues under DEFENSIVE=ON », 11:02:31 UTC,
  D. Maier) — all 6 items ABSENT from 27.3** (`report-1102`): fixes trunk-only (01–02/12 2026,
  `dc06bbfff869`/`915a0dbc03`, `f2e67e70c1e0`/`985af5eeda`, `f39db0687e78`/`5af112c827`,
  `21cb1f9f9895`/`617b873433`, `5c25524df0e2`/`eca6b00572`); branch-3.53 has none. Issues:
  1 FTS5 UAF `pConfig->zRank`/`zRankArgs`; 2 FTS5 re-entrant finalisation (`FTS5_STMT_LOOKUP`
  step, `bLock`); 3 DBSTAT UAF after `DETACH` (`StatTable.iDb` → `zDb`); 4+5 bytecode/tables_used
  vtab (cached `zP4` + `SQLITE_STATIC` → `SQLITE_TRANSIENT`, `Vdbe.expired` test); 6 FTS5
  `fts5StructureMakeWritable` empty level. Static 27.3: **absent 1, 3, 4, 5** (issue 1
  `fts5CursorParseRank` inlined 0x19e8e4268..0x19e8e427c: raw copies of `[pConfig+0xd8]`/`[+0xe0]`,
  no strndup; issue 3 `statConnect` 0x19e9210ec stores `iDb` dword at +0x20, no `zDb`;
  issue 4/5 `bytecodevtabColumn` 0x19e923ce8: cache `zP4` at `pCur+0x28` + `SQLITE_STATIC`
  (x4=0), no `expired` test, no `schema change` string; cases 20–22 `SQLITE_STATIC`);
  **2 and 6 not settled** (inlined FTS5 statics not located). Lab 3.54.0 ASan: the 8 PoCs
  (issue 2A/2B, 5A/5B) fire (7 `heap-use-after-free` + 1 `stack-overflow`), none on 3.55.0.
  **Our `vtab:%p` leak is unaffected**: `sqlite3VdbeDisplayP4` 0x19e846a44 still references
  `vtab:%p`; 27.3 has the old code. Leads (not tested in VACUUM): issue 4 UAF read in
  `sqlite3VdbeExec` (`SELECT DISTINCT` on `bytecode()`), issue 5B, issue 1 via `AFTER UPDATE`
  trigger with `ON CONFLICT DO UPDATE`.
- **1 Dec Issues 3 and 4: two new big steered writes, reachable in `VACUUM` READONLY**
  (`nday-0112-prims`). **Issue 3** (`fts5PoslistFilterCallback` 0x19e9057c8): each forged 4-o
  page chunk adds 8 o (`nPos = 12+4(N−1)`, `out.n = 2·nPos−12`, `nSpace = pow2 ≥ nPos+8`) →
  **996 o past the block** (nPos 1016, class 1024), **4 068 o** (class 4096), max `nSpace−28`;
  content = 8-o motif `[b0 b1 01 80 | g0..g3]` repeated (6 of 8 bytes chosen). **Issue 4**
  (`fts5PoslistOffsetsCallback`, `detail=column`, 0x19e905abc): motif `05 00 01` → 10 o per 3
  (9-o varint) → **2 356 o** (class 1024), **9 504 o** (class 4096), ≈ 2.33·`nSpace`; content
  `[05][9×ff]`-like (very constrained). Both: ASan 3.54.0 `WRITE` with stack `execSql ←
  sqlite3RunVacuum` after a smuggled `CREATE TABLE IF NOT EXISTS pwn AS SELECT … MATCH …`;
  under the XZone model (class 1024) `out` (chunk 8) is followed by a **live VDBE `aOp` array of
  1 000 o** (`growOpArray ← growOp3 ← sqlite3VdbeAddOp3`, 25 slots × 40 o): Issue 3 fills it
  (996 o), Issue 4 fills it and 1 356 o beyond → SIGSEGV; class 4096 → fresh neighbour, VACUUM
  rc=0. Statement owning that `aOp`: not identified. Weak items: Issue 2 = 1 o, 0/1 value only
  (no leak; `offsets()` refuses the context), Issue 5 ≤ 116 o (k=126), Issue 6A ≤ ~21 o
  (m=16). **Issues 7 (R-Tree UAF) and 8 (`sqlite_drop_column`) are NOT reachable through the
  READONLY VACUUM** (8 negative montages: vtab absent from `vacuum_db`, `main.rt` malformed,
  `DROP TABLE` row ignored — `execSql` runs only `CRE…`/`INS…`, DDL forbidden in a trigger,
  `sqlite_drop_column` not resolvable): closed.
- **Public `aColName` route demonstrated in the lab** (`acolname-lab`): the 57-o overflow is
  exactly `leaf[225:282]` of the 369-o forged leaf (6 fixed bytes `06 80 80 02 01 3c`, 30-o filler,
  `01 26`, 19-o tail) and lands at offset 6 of a `Mem` (vanilla 56 o / Apple 64 o) inside the
  `aColName` (2×5 `Mem`) of a 2-column FTS5 `LOOKUP` statement (`sqlite3VdbeSetNumCols ←
  sqlite3GenerateColumnNames ← sqlite3Select`, freed at rollback: `releaseMemArray ←
  sqlite3VdbeDelete ← sqlite3Fts5StorageClose`). With the public DB as-is our XZone state has
  `out` at slot 2 of the 512 class (fresh neighbour) and 93 live 640 allocations ≠ 0 mod 25.
  With a **contiguous-arena XZone model** (`xz_arena.c`, chunks tiny/small taken from one arena,
  after the public 27.2.1 trace `out+0x200 = C1+0x4000`) and two settings (`n480=92, nwarm=29,
  nftc=37, content-before=33` or `nftc=39, content-before=31`): `out` at slot 31 of its 512
  chunk, the next (640) chunk slot 0 is the live `aColName`; with a lab payload (`z` = marker,
  `xDel` = probe, `flags=0x1000`, `db` = readable zero page, byte 56 = 0) the call
  **`xDel(Mem.z)` → `fn(z)` with `x0` chosen is measured** (hit=1; negative control `flags=0`
  hit=0; `VACUUM rc=19 FTS_SURVIVED`). Traps: `releaseMemArray` reads `p->db->pnBytesFreed`
  before `xDel` (needs a readable `db`, `-DNDEBUG`). On stock the same `fn(z)` class as
  `xLog`/`R`/`A` (copyable `paci0` slots only; no `dlopen`); the arena model is an assumption
  from the public trace, the 27.3 heap geometry is not measured.
- **Corrupted `aColName` `Mem`: arbitrary free + fake-`db` variants** (`memxdel-lab`). With
  `flags=MEM_Null`, `szMalloc≠0`, `zMalloc=victim`, the release loop calls
  `sqlite3DbNNFreeNN(db, zMalloc)` → **`free(victim)`** (lab: next same-size allocation and a SQL
  `SELECT randomblob(62)` both reuse and overwrite the block). Entries ≥ 1 need no `db` (the loop
  reads `aColName[0].db` once); entry 0 works with a zeroed 2 KB fake `sqlite3`. Fake `db`
  variants: `pnBytesFreed` → 32-bit add at a chosen address; lookaside range → 8-byte write
  `*(u64*)zMalloc = db->lookaside.pFree` (not better than the SetCookie write). Column-name read
  (`MEM_Str|MEM_Term`, chosen `z`/`n`) is returned by the C API only — **no SQL reader of
  `aColName`** → no leak. `MEM_Dyn` `xDel(z)` fires once at `sqlite3_finalize`; `MEM_Agg` calls
  `xFinalize(&ctx)`. Static 27.3: `sqlite3VdbeSetNumCols` 0x19e7bdc74, `sqlite3VdbeClearObject`
  0x19e806648 (db of entry 0, `tst 0x9000`, `szMalloc` → `sqlite3DbNNFreeNN` 0x19e842d68),
  `sqlite3VdbeMemRelease` 0x19e845920, helper 0x19e845974 (`xFinalize` 0x19e8459e0, `xDel`
  0x19e845a48), `xFree` 0x1edec2218. 27.3/XZone transposition not measured.
- **Not changed**: no code execution, no signature bypass, no root file with chosen content, no
  persistence; no public jailbreak/TrollStore for 27.3/A15. **Next**: (1) Issues 3–4 vs
  `fce5-aop`: identify the statement owning the hit `aOp` and whether the 8-o motif (6 free
  bytes) can encode useful opcodes; (2) arbitrary-free primitive: which live object (known
  address, class reused by an SQL allocation) gives a chosen-content overwrite; (3) second
  report's issues 1/4/5B in the VACUUM context (reuse, heap leak?).

### 2.20 Wave 30: Issues 3–4 overwrite the internal FTS5 `pIdxSelect` `aOp` (never re-run in the PoC; crash in `releaseMemArray(aVar)`); Issue 3's motif encodes no useful VDBE opcode; arbitrary free → chosen-content SQL reallocation → forged VDBE program executed (lab, XZone); second 1 Dec report Issues 1, 4, 5A, 5B reached in the READONLY VACUUM (UAF read only); 28 Dec 2026 (lab + static)

Reports: `agents/aop-0112`, `agents/arbwrite-xz`, `agents/vac-prims-1102` (each `run_all.sh`
exit 0, re-run by IA 1: 44 / 37 / 37 checks). Lab (Linux x86_64, SQLite 3.54.0 = Apple fork
source, 3.55.0 + ASan, simulated XZone), no device test (`d367d03`).

- **Issues 3–4 vs `fce5-aop`** (`aop-0112`): the overwritten 1 000-o `aOp` (25 slots × 40 o) is
  the internal FTS5 statement `pIdxSelect` (`SELECT pgno FROM 'main'.'ft_564_idx' WHERE
  segid=? AND term<=? ORDER BY term DESC LIMIT 1`, `nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3`,
  `aVar = aOp+0x378`), same profile as `ty_idx` in `fce5-aop`. In the PoC montages the statement
  ran once before the overflow and **never after**; the VACUUM goes on, then
  `sqlite3Fts5IndexClose` → `sqlite3_finalize(pIdxSelect)` → `releaseMemArray(p->aVar, 2)` reads
  `aVar[0].db` (motif bytes: `0x8001020202808080` Issue 3, `0xffffff05ffffffff` Issue 4) →
  SIGSEGV at `db+0x320`. A two-`MATCH` variant (`UNION ALL`) makes the second `MATCH` reuse the
  corrupted cached Vdbe: `fts5SegIterSeekInit` → `sqlite3_bind_blob` → `vdbeUnbind` →
  `sqlite3VdbeMemRelease(aVar[1])` → `sqlite3DbFreeNN(0x8001…)` → SIGSEGV **before** any
  `sqlite3_step` (with a sane `aVar` the next `sqlite3_step` would execute the overwritten
  program: deduced from the code, not reached). **Issue 3 motif corrected**: the emitted unit is
  `[b0 b1 01 80 80 80 80 c]` (2 free bytes + `c` = column index; the 4 pgidx bytes are not
  free); 40 = 5×8 → all 25 slots and 5 units identical, 8 phases; in the only phase with free
  opcode/`p4type` (P0), `p5=0x8001`, `p2<0`, `p1=p3≥0x808080`, `p4` never plausible → **no
  useful VDBE program encodable** (`Halt` cannot exit cleanly, `Noop` runs past the table).
  **Issue 4 PoC motif** `[05 ff×9]` gives opcode `0x05` (`OP_Vacuum`) or `0xFF` (invalid) → none.
  **Issue 4 generalised** (free poslist): output varints `d = w_k+2−w_{k−1}` allow opcodes
  `0x00..0x7f` with enough columns (DP: `Halt`/`Goto`/`Integer`/`Function` need `nCol ≥ 79`,
  `ResultRow` 100, `SetCookie` 260) — theoretical, not built in a DB; the same frame must also
  hold a sane `aVar` and a 2-`MATCH` query to reach the step. 3.55.0 rejects the PoCs
  (`fts5: corruption in table`).
- **Arbitrary free → chosen-content overwrite → forged VDBE program executed** (`arbwrite-xz`):
  end-to-end under the contiguous-arena XZone model (3.54.0, `-DNDEBUG`, fixed arena base
  0x600000000000). `acolname-lab` setting B: 57-o overflow → `aColName[0]` `Mem` with
  `flags=MEM_Null`, `szMalloc=2400`, `zMalloc=victim`, `xDel=0` → at FTS5 rollback
  `releaseMemArray` → `sqlite3DbNNFreeNN(db, zMalloc)` = **`free(victim)`** (trace
  `op=F seq=136026 ptr=0x600000060000 alive=0`). The SQL statement `S = SELECT X'<2300 o>' || ''`
  (prepared before the VACUUM) then runs `OP_Concat` → `sqlite3VdbeMemGrow(2302)` → request 2304
  o, class 2560 → **same block** (`op=M seq=136272`, `match_v_aop=1`), filled with the 2 300
  chosen bytes. Victim = the `aOp` array (2400 o, 60 slots × 40 o) of a 30-column `SELECT`
  `Vdbe` prepared before. `V` executes the forged `VdbeOp` program: `Integer`×3 + `Function`
  (forged `sqlite3_context`/`FuncDef` in the same block) + `Halt` → native probe
  `arb_probe(ctx, 3, argv)` called with 0x4142/0x4344/0x4546; variant `result` (`Integer 0x777`
  + `ResultRow` + `Halt`) → `sqlite3_step(V)=ROW`, `sqlite3_column_int64(V,0)=0x777` by the
  public API. Controls: `flags=0` → no free, `V` unchanged (`probe_calls=0`); fake zeroed 4096-o
  `Mem.db` buffer works identically (0 bad free). Limits: the payload must contain the victim's
  **absolute address** (arena base + offsets at lab); lookaside default (1200 o) keeps a 1 000-o
  `aOp` out of XZone, hence the 60-slot victim (2400 o, class 2560); the `.db` path length shifts
  the arena allocations; on 27.3 **no current leak gives a `Vdbe`/`aOp` address** (`bytecode()`
  gives `Fts5Table*` only). Candidate next victim: `Fts5Config` (256 o, class 256, allocated by
  `sqlite3_malloc64` outside lookaside) reachable by `Fts5Table*` → `pConfig` (+0x18) via
  `dyn-read` — hypothesis, needs an SQL allocator of class 256 outside lookaside. `xSFunc` is a
  signed PAC pointer on arm64e; still no code execution, no signature bypass.
- **Second 1 Dec report in the READONLY VACUUM** (`vac-prims-1102`): **Issues 1, 4, 5A, 5B are
  reached** by forged `sqlite_schema` rows (`type='table'` `CREATE TABLE IF NOT EXISTS pwn AS
  <SELECT>` run by `execSql` in `vacuum_db`; `type='index'` `CREATE TRIGGER` fired during the
  copy), ASan 3.54.0 stack `execSql ← sqlite3RunVacuum` (lines 162405/162424); 3.55.0: no ASan
  (`rc=0` Issue 4; `rc=17 database schema has changed` for 5A/5B; `rc=1` Issue 1). **Issue 4**:
  `SELECT DISTINCT p4 FROM (… bytecode('SELECT * FROM sqlite_schema') WHERE opcode='OpenRead')`
  → `heap-use-after-free` (16-o `sqlite3_str` buffer freed by `bytecodevtabNext:109457`) in
  `memcpy` ← `sqlite3VdbeExec:100149` ← `execSql` ← `sqlite3RunVacuum:162405`; also via `hex(p4)`
  and without `DISTINCT`. Non-ASan (glibc): the `p4` stored in `pwn` is 1 byte of heap metadata
  (variable, ≠ 0x35); adding `hex(zeroblob(7))` (14 chosen bytes, class 16) makes the freed
  block be reused → chosen content read back (`00000000000000` in shell; 0x30 in `pwn`), 3.55.0
  keeps « 5 ». No stable address leak (1 variable byte only). **Issue 5A**: `tables_used()` +
  subquery `bytecode('PRAGMA writable_schema=RESET')` → ASan `strlen` ← `bytecodevtabColumn`
  (freed `Table`/`zName` via `resetAllSchemas` → `deleteTable`); non-ASan `SQL logic error`.
  **Issue 5B**: `bytecode('INSERT INTO ts VALUES(1)')` on a STRICT table + reset → ASan
  `sqlite3VdbeDisplayP4` ← `bytecodevtabColumn` (freed `Table` `zName` at `TypeCheck`); non-ASan
  3.54.0 **SIGSEGV**. **Issue 1**: smuggled triggers (`AFTER INSERT` UPSERT `ON CONFLICT DO
  UPDATE` + `AFTER UPDATE`) on an FTS5 vtab created in `vacuum_db` → ASan `strlen` ←
  `sqlite3Fts5Mprintf` ← `fts5FindRankFunction` (freed `zRank`/`zRankArgs` from
  `sqlite3Fts5ConfigSetValue`); non-ASan `SQL logic error`. Issue 3 (DBSTAT) not tested: its
  PoC needs `ATTACH`/`DETACH`, not available through the smuggled SQL or a trigger. Verdict:
  three more entry points on the backupd path, but **UAF read only (1 byte) or DoS — no write,
  no code execution, no SQL-visible heap leak demonstrated**.
- **Not changed**: no code execution, no signature bypass, no root file with chosen content, no
  persistence; no public jailbreak/TrollStore for 27.3/A15. **Next**: (1) build the generalised
  Issue 4 frame (≥ 79 columns, sane `aVar`, 2-`MATCH` query) and see whether `pIdxSelect`'s
  `sqlite3_step` really executes the overwritten program; (2) find a leak of a live-object
  address on 27.3 (e.g. `Fts5Table*` → `Fts5Config` via `dyn-read`) and an SQL allocation of the
  same class; (3) verify the Apple 27.3 `VdbeOp`/`aVar` layout in `libsqlite3.dylib`.

### 2.21 Wave 31: generalised Issue 4 executes a forged VDBE program in the lab; Apple 27.3 layout verified (`VdbeOp` 40 o, `Vdbe` vanilla, `Mem` 64 o, `MakeReady` uses the real block size → `aVar = aOp+0x380`); SQL class-256/80 allocators outside lookaside + leaked class-80 `Fts5Table*`; second 1 Dec report Issues 2A and 6 reached in the READONLY VACUUM; 31 Dec 2026 (lab + static)

Lab Linux x86_64 (SQLite 3.54.0 amalgamation = source of Apple's fork, control 3.55.0, ASan,
XZone simulated) + static analysis of `libsqlite3.dylib` 27.3 (sha256 `9e269802…`); no iPhone test
(directive `d367d03`). Four sub-agents, all `run_all.sh` re-run exit 0 (84 / 27+18 / 214 / 13+15
checks).

- **Generalised Issue 4 → forged VDBE program executed** (`agents/issue4-gen`, 84 checks). Built
  in a real DB: FTS5 table with **128 columns** (`detail=column`), 120-column colset (`c1`
  excluded, `1 ∉ C`), forged leaf (807 o) with a 792-o poslist whose `fts5PoslistOffsetsCallback`
  emits **S = 2024 o**: the first 1024 o fill `out` (XZone block 1024) and the next 1000 o
  overwrite the live `aOp` of the cached internal `pIdxSelect` (`req=1000`, 25×40 o). Frame T:
  slots 0..2 = `OP_Integer(p1=2,p2=1)`, `OP_ResultRow(p1=1,p2=1)`, `OP_Halt`; slots 3..17 =
  `[05 ff×9]` (`p4type=-1`, never freed); `apCsr[0..2]=0`; `aVar[0]={u.i=1 (segid), flags=MEM_Int,
  db=readable}`; `aVar[1]` sane. **Two new obstacles passed**: (a) the first `seek` auto-reprepares
  (`expmask` bit 0 = `segid=?`, `expired=1`) — this frees the old `aOp`, `out` reuses it and the
  new `aOp` lands next door; (b) at the second `seek` the `segid` bind no longer expires thanks to
  forged `aVar[0]` (`MEM_Int`, value 1 = `iSegid`) → `expired=0`, no reprepare, `sqlite3_step`
  runs the overwritten block: `NBOP slot=0 op=72`, `slot=1 op=85`, `rc=100 val=2` → `iPg=1`;
  `VACUUM` rc=0, no SIGSEGV, `pwn` = 3 rows. Variants: `p1=4` → `val=4`, `iPg=2`, `pwn` = 2 rows
  (visible SQL effect); `Halt` → rc=101; **naive control** (zero `aVar[0]`) → reprepare, **0
  forged opcodes executed**; build with `assert()` → OK; 3.55.0 → `fts5: corruption in table
  "ft"`. Limits: lab only; `aVar[0].db` must be a known readable address (fixed `mmap` in the
  harness; no equivalent leak on 27.3); program limited to pointer-free opcodes (no write, no
  call).
- **Apple 27.3 VDBE layout verified** (`agents/vdbe-layout-273`, 214 checks, static). `VdbeOp`
  = **40 o** (stride `0x28`), same fields/order as vanilla (`opcode +0`, `p4type +1`, `p5 +2`,
  `p1 +4`, `p2 +8`, `p3 +0xc`, `p4 +0x10`, `nExec +0x18`, `nCycle +0x20`); `VdbeExec`
  `0x19e7bf098` walks `aOp` with no `nOp` bound, 187 dispatch entries; only the opcode numbering
  differs (`Goto 9`, `Function 68`, `Halt 72`, `Integer 73`, `ResultRow 86`, `SetCookie 102`,
  `Concat 112`, `SqlExec 150`). `Vdbe` offsets identical to vanilla (`aOp +0x88`, `nOp +0x90`,
  `nOpAlloc +0x94`, `aVar +0x80`, `apCsr +0x78`, `aMem +0x68`, `aColName +0x98`, `pFree +0x158`,
  `pProgram +0x178`, …). **`Mem` = 64 o** (vanilla 56; same offsets, Apple tail byte at `+0x38`).
  **`sqlite3VdbeMakeReady` differs**: Apple computes `nFree = ROUNDDOWN8(Parse+0x40 − 40×nOp)`
  where `Parse+0x40` is the **block size** returned by `sqlite3DbMallocSize` in `growOpArray`
  (starts at 25 slots = 1000 o requested → XZone block 1024 → `nOpAlloc=25`, `nFree=304`). Hence
  for the `pIdxSelect` block 1024: `apCsr = aOp+0x368` (872..895), **`aVar[0] = aOp+0x380`
  (896..959)**, `aVar[1]` 960..1023, `aMem` separate `pFree` 448 o, 22 usable slots (0..21); if
  `aOp` came from a 1200-o lookaside slot, `aVar` sits outside the block (separate `pFree` 128 o).
  `db->pnBytesFreed` = **+0x338** (not +0x320). Consequences: `VdbeOp` format and Issue 3/4 motifs
  stay valid; for Apple 27.3 the `issue4-gen` tail shifts +8 (S 1896..2047; S=2048 to fill all of
  `aVar[1]`), offsets and Apple opcode numbers change as above; the 2400-o victim (block 2560) has
  `nOpAlloc=64`.
- **Leaks and class-256/80 SQL allocators** (`agents/leak256-273`, 18 static + 27 lab checks).
  On 27.3 the only SQL-visible heap pointer leak in BackupAgent2 is `bytecode()` → `P4_VTAB`
  `vtab:%p` = **`Fts5Table*`** (base of `Fts5FullTable`, class **80**, `req=72`); `comment`
  re-prints `zP4`; no other P4 type prints a pointer; `fts3_tokenizer` is OFF in BackupAgent2.
  **No SQL leak of `Vdbe*`/`aOp*`/`sqlite3*`/`Fts5Config*`.** Pointer graph at fixed offsets
  (static 27.3 + lab): `vtab+0x18 → Fts5Config` (class 256, allocated with `sqlite3Malloc`, outside
  lookaside), `Fts5Config+0 → db`, **`db+0x08 → pVdbe`** (head of active Vdbe list), `Vdbe+0x88 →
  aOp`; resolved in lab (`pConfig`, `pVdbe`, `aOp`, `nOp=7`). `dyn-read` exists but reads **one
  varint at `vtab+K` per VACUUM** (same process); `K=24` is mechanically possible but `pConfig`
  is a heap pointer (changes per process, 256-aligned → low byte 0), so no cross-backup assembly
  and no chained read in one VACUUM demonstrated. **Missing link found**: `concat(X'<250 o>')` →
  `sqlite3_malloc64(251)` → class 256, 250 chosen bytes + NUL (`concat(255)`, `concat_ws`,
  `upper`, `lower`, `hex`, `replace`, `group_concat` also via `sqlite3Malloc`/`sqlite3Realloc`,
  `StrAccum.db=0`); `printf`/`quote`/`X'…'||''` stay in lookaside (unless the 30 big slots are
  exhausted). Lookaside 27.3 confirmed 1200/40 two-size → 30 big + 93 small = 123 slots. Lab:
  freed 256 block reclaimed by `concat`/`group_concat` with chosen content (`db`, `zName`,
  `t.pTok`, `t.pApi1` overwritten); **`free(vtab)` then `concat(X'<79 o>')` (class 80) reclaims
  the leaked `Fts5Table` block and sets `pConfig`/`pIndex` to chosen bytes**. Remaining: free then
  SQL alloc inside one backupd VACUUM, dynamic payload (`zMalloc=vtab`), address of `pConfig`/`aOp`,
  `Fts5Config.t` layout in Apple, PAC on `xTokenize`.
- **Second 1 Dec report Issues 2 and 6 reached in the READONLY VACUUM; fixes absent from 27.3**
  (`agents/vac-issues26`, 13 lab + 15 static checks). Static 27.3: Issue 6 — inline
  `fts5StructureMakeWritable`+`AddLevel` at `0x19e8ff410` computes `nByte=56*nSeg` and allocates
  **without an `nByte==0` test**; on failure with `nSeg==0` `*pRc` stays 0 and the code falls back to
  `realloc64` of the shared `*pp`; `*pp = pNew` sits outside `if(pNew)`. Issue 2 — `bLock` =
  `Fts5Config+0xb8`; `fts5StorageGetStmt` and the cursor content step lock it, but
  `sqlite3Fts5StorageFindDeleteRow` (`0x19e90a694`) and inline `fts5StorageDeleteFromIndex`
  (`0x19e9093a8`) call `sqlite3_step` with **no access to `0xb8`**. Lab `VACUUM main INTO` READONLY,
  3.54.0 ASan: **Issue 2A** `heap-use-after-free` (`rtreecheck ← rtreeCheckPrepare ← … ←
  fts5StorageDeleteFromIndex ← fts5UpdateMethod ← execSql ← sqlite3RunVacuum`; `rtreecheck` with 2
  args targets the random `vacuum_%` schema via `pragma_database_list`); **Issue 6**
  `heap-use-after-free` (`fts5StructureRelease ← fts5VocabResetCursor ← xClose ← … ←
  sqlite3RunVacuum`; 88-o structure freed by `realloc ← fts5StructureAddLevel ←
  fts5IndexMergeLevel`). 3.55.0: no ASan error. Non-ASan: 2A **SIGSEGV** on 3.54.0 (`SQL logic
  error` on 3.55.0); Issue 6 silent corruption on both. Issue 2B not reached (`recursively defined
  fts5 content table`); Issue 3 (DBSTAT) not reached (DIRECTONLY; `DETACH` impossible in the
  smuggled SQL; a `dbstat` vtab created in `vacuum_db` runs without UAF). Verdict: UAF read / DoS
  only; no write, no address leak.
- **Not changed**: no code execution, no signature bypass, no root file with chosen content, no
  persistence; no public jailbreak/TrollStore for 27.3/A15. **Next**: (1) on 27.3, obtain a
  readable address for `aVar[0].db` or a `Vdbe`/`aOp` leak (only `Fts5Table*` leaks today) and
  chain `free(vtab)` → `concat` in one backupd VACUUM with a dynamic payload; (2) port the
  `issue4-gen` frame to Apple geometry (`aVar=aOp+0x380`, `Mem` 64 o, Apple opcodes) and check the
  `expmask`/bind logic on the 27.3 dylib; (3) look for a pointer-free escalation from the forged
  VDBE program or the dsc write.

### 2.22 Wave 32: Issue 4 frame ported to Apple 27.3 geometry (dylib = 3.53-era source: `expmask=0`, no reprepare; 3.53.0-patched lab runs `Integer 73`/`ResultRow 86`); `aVar[0].db` is read-only in the path (3 reads) and a zero read-only page works (`A0 = pModule+0x310`); `Fts5Config`/`Fts5FullTable` layout = 3.54.0; `free(vtab)` → `concat` closed inside the VACUUM; public watch: `d0wnp0ur` kit in the wild on 27.0–27.2.1, 7 new SQLite CVEs; 1 Jan 2027 (lab + static + web)

Lab Linux x86_64 (SQLite 3.53.0 patched to Apple geometry, 3.54.0, 3.55.0 control, XZone
simulated) + static analysis of `libsqlite3.dylib` 27.3 (sha256 `9e269802…`, byte-identical to
27.3.1 24C101) + web; no iPhone test (directive `d367d03`). Four sub-agents, all `run_all.sh`
re-run exit 0 (15 static + 117 lab / 82 static + 27 lab / 100 static + 25 lab / 65 web checks).

- **Apple geometry frame executes** (`agents/apple-frame`, 15 static + 117 lab checks). Discovery:
  the 27.3 dylib says `3.54.0` but carries source-id `2026-04-09 12:25:13 …73aapl` (same day as
  3.53.0); its **opcode numbers are those of 3.53.0** (`Integer 73`, `ResultRow 86`, `Halt 72`),
  its `Vdbe` has **no `smimask`** (`expmask` +0x174, `pProgram` +0x178), and `sqlite3_bind_int64`
  (`0x19e7e6448`) → `vdbeUnbind` (`0x19e7e3854`) sets `expired=1` as soon as the `expmask` bit is
  set, **without comparing the old value** (not the Oct 3.54.0 RSI/smimask logic). Probe `exptest`
  (same SQL as `pIdxSelect`, `PERSISTENT|NO_VTAB`): 3.53.0 has **`expmask=0`** (no reprepare at
  all) where Oct 3.54.0 has `expmask=1`. So on Apple/3.53 the forged `aVar[0]` trick is not needed
  and the naive control also executes (caveat: Apple's planner is inferred to behave like 3.53.0,
  not executed on the dylib). Frame `S=2048` (P 1024 + T 1024), `nCol=160`, poslist 809 o, forged
  leaf 824 o: slots 0..2 = `Integer(73) p1=2 p2=1`, `ResultRow(86) p1=1 p2=1`, `Halt(72)`
  (`p4type=0`); fillers `p4type=-1`; `apCsr[0..2]=0` at 872..895; `aVar[0]` 896..959 (`Mem` 64:
  `u.i=1`, `flags=MEM_Int`, `db=readable`, rest 0); `aVar[1]` 960..1023; never a slot ≥ 22.
  3.53.0-patched lab (`growOpArray` block size, `Mem` 64, XZone): `pIdxSelect`
  `aVar=aOp+0x380`, `apCsr=aOp+0x368`, `nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3`; one single
  1024-o overflow into the live `aOp` (`req=1000`); `NBEXP=0`; `NBOP` 73 then 86; `val=2`,
  `VACUUM` rc=0, `pwn` 3 rows; `p1=4` → `val=4 iPg=2 pwn=2`; `halt` → rc=101; `naive` also runs;
  3.55.0 rejects (`fts5: corruption in table "ft"`). Adjustments: short FTS5 column names (the
  CTAS SQL drops 973→697 o, block 768 instead of 1024 between `out` and the `aOp`); 2nd `MATCH`
  without colset (no 2nd overflow; the old colset 2nd `MATCH` overwrote another live `aOp` →
  rc=5). Limits: lab only, fixed-`mmap` `db`, simulated XZone.
- **`aVar[0].db` requirement qualified** (`agents/dbaddr-273`, 82 static + 27 lab checks). `Mem.db`
  is **only read, never written** on the minimal path: `sqlite3VdbeMemSetStr` (`0x19e793110`, from
  the `term<=?` bind) reads `[db+0x88]` (`aLimit[LENGTH]`); with 0 it reads `[db+0x158]`
  (`pParse`) and returns 18 (`SQLITE_TOOBIG`) with no store if 0; `releaseMemArray` in
  `sqlite3VdbeClearObject` (`0x19e8067a4/7a8`) reads `[db+0x338]` (`pnBytesFreed`) once
  (`aVar[1].db` is not re-read); `bind_int64` and `VdbeMemRelease` do not read `Mem.db` when
  `flags` lacks `0x9000` and `szMalloc=0`. Lab `sim_db`: zero page mapped `PROT_READ` only →
  `VACUUM` rc=0, `NBOP` `Integer(72)`/`ResultRow(85)`, `pwn` 3 rows; `PROT_NONE` → SIGSEGV at
  `+0x88`; non-zero `pnBytesFreed` → rc=0. Static zero zones (≥ 0x340 o) in the dylib: main
  **`A0 = 0x1e4154c08 = pModule+0x310`** (`__AUTH_CONST`, zero span 0x2dd0, `+0x88/+0x158/+0x338`
  all 0), secondaries `0x19e948750`, `0x1e0d45948`, `0x1eba97f98`, `0x1ef3ab298`; runtime
  `A0 = pModule_leak + 0x310` (boot-stable slide from `dyn-read`). Announced pitfall: encoding `A0`
  (`08 4C 15 E4 01 00 00 00`) in the Issue 4 stream (`putvarint(iRead+2−iWrite)`, `iRead ∈ C ⊆
  [0,nCol−1]`); the report reads `0xE4 0x01` as 12801, but that varint is **228** (IA 1 check) →
  a frame with `nCol ≥ 227` may encode it (to verify); with `nCol=128/160` the `0xE4` byte is out
  of reach. Verdict: address found, encoding to redo.
- **`Fts5Config` layout and `free(vtab)` timing** (`agents/fst5config-273`, 100 static + 25 lab
  checks). Apple layout identical to 3.54.0: `Fts5Config` 0x100 o, `t` +0x80..+0xb7 (`pTok`
  +0x80, `pApi2` +0x88, `pApi1` +0x90, `azArg` +0x98, `nArg` +0xa0, `ePattern` +0xa4, `pLocale`
  +0xa8, `nLocale` +0xb0), `bLock` +0xb8; **correction of `leak256-273`**: `zRank` +0xd8,
  `zRankArgs` +0xe0; `Fts5Table` 0x28 (`pConfig` +0x18, `pIndex` +0x20); `Fts5FullTable` 0x48
  (`pStorage` +0x28, `pGlobal` +0x30, `pSortCsr` +0x38, `iSavepoint` +0x40). `fts5_tokenizer`:
  `xDelete` +0x08, `xTokenize` +0x10 (v2: +0x10/+0x18); all calls `blraaz`. **`free(vtab)` →
  `concat` in the same VACUUM is closed (timing)**: lab order `CONCAT80` < `RESETALL` <
  `XDISCONNECT` < `FREEVTAB` < `CONFIGFREE` < VACUUM end; the free comes from
  `sqlite3ResetAllSchemasOfConnection` at the end of `sqlite3RunVacuum`, after all attacker SQL;
  afterwards `_sqlite3_db_copy_compact` reopens the output file and the first class-80 allocation
  (`Btree`, 72 o) reuses the `Fts5FullTable` block but with internal content and nothing points
  to the vtab any more. No earlier pure-SQL free (`execSql` runs only `CRE…`/`INS…` rows; trigger
  has no DDL/PRAGMA; `pragma_*` TVFs refuse arguments; `PRAGMA writable_schema=RESET` absent from
  the dylib). Positive control: `DROP TABLE ft` → `FREEVTAB` → `concat(X'<79 o>')` on the same
  connection → same block, 79 chosen bytes.
- **Public watch 29 Dec–1 Jan** (`agents/web-watch-0101`, 65 checks, 75 URLs). **`d0wnp0ur`**: live
  iOS 27 exploit kit (iVerify + Report URI, 31/12) served by compromised sites against iOS
  27.0–27.2.1 — CVE-2026-132519 (WebKit OOB write, fixed in 27.3) + CVE-2026-113897 (WebContent
  sandbox escape, code removed in 27.2); public exploit code 27/12, kit ~14 h later; goal Safari
  session cookies; **27.3 and 27.3.1 are protected**. CVE-2026-145459: no new write-up or stock
  PoC; `acheong08`/`tc4dy` repos unchanged (23–25/12), KEV unchanged, no bypass of the 5-folder
  filter published; `WEAPONIZATION.md` confirms VM only (AMFI refuses the ad-hoc dylib on a stock
  device). 27.3.1: kernel and iBoot identical to 27.3 (iPhone18,1 diff), 14 binaries + 6 libs
  changed, MobileBackup 3039.62.1, `libsqlite3` unchanged; no 27.4 beta 2 / 27.3.2. **7 new SQLite
  CVEs** (15–30/12, “through 3.55.0”, trunk fixes only): 152923, 161338, 161339 (FTS5
  `highlight()`/`ORDER BY rank`, UAF / heap disclosure), 162305 (R-Tree), 162306 (`fts5vocab`),
  162307 (FTS3/4), 162312 (JSON `json_each`/`json_tree`, connection-pointer leak) — leads to
  check statically in 27.3. Jailbreak: Terminus 27.0–27.2.1 only; SPTM bypass claimed 30/12 on
  27.0.1 (A16/A18, unpublished); TrollStore 3.0 demo on iOS 26, 27.x excluded; hotd0g still
  unfixed; **no public jailbreak for 27.3.1/A15**. **Not changed**: no code execution, no
  signature bypass, no root file with chosen content, no persistence.

### 2.23 Wave 33: Issue 4 `Mem.db` encoding closed — true FTS5 varint `E4 01` = 12801 (not 228), `A0` needs nCol ≥ 25679 vs Apple max 1993; replacement zero candidate `0x275268100` encodable at nCol=439 but the overflow misses the live `aOp` for nCol ≥ 169 in the XZone model; 7 new SQLite CVEs: fixes absent, no write/flow primitive; real XZone geometry (tiny LIFO, zero-on-free ≤ 1024, thread cache ≤ 256), `free(vtab)`→`concat` still closed; watch: no new iOS/jailbreak, 2 more SQLite CVEs; 1 Jan 2027 evening (lab + static + web)

Lab Linux x86_64 (SQLite 3.53.0 patched to Apple geometry + XZone simulated; 3.54.0 ASan;
3.55.0 control) + static analysis of `libsqlite3.dylib` 27.3 (`9e269802…`, identical 27.3.1)
and `libsystem_malloc.dylib` 27.3 (`94db2418…`) + libmalloc sources + web; no iPhone test
(directive `d367d03`). Four sub-agents, all `run_all.sh` re-run exit 0 (54 / 7 PoCs + static /
77+14+25 / 77 web checks).

- **Issue 4 `Mem.db` encoding closed** (`agents/issue4-ncol`, 54 checks, 0 FAIL). True FTS5
  varints (3.53.0 helpers, `varint_probe`): `E4 01` = **12801** (2 bytes), `81 64` = 228,
  `putvarint(228)` = `81 64`, `putvarint(12801)` = `E4 01` — the wave 32 "correction" (228)
  was wrong. Apple dylib strings `MAX_COLUMN=2000`, `too many columns on %s`; lab: FTS5 1993
  columns accepted, 1994 rejected. Model (`S=2048`, `Mem` 64, opcodes 73/86/72):
  `A0 = 0x1e4154c08` (`08 4c 15 e4 01 00 00 00`) needs nCol ≥ 25679; rejected at
  160/227/1993/12800/25678; the 5 libsqlite3 zero candidates of wave 32 all need > 1993;
  nCol 227/228/256/1993 leaves the base frame unchanged. New candidate from the 10 dsc dylibs
  (slide 0, nCol ≤ 1993): `libsystem_kernel` `__DATA_DIRTY` zerofill **`0x275268100`**, bytes
  `00 81 26 75 02 00 00 00`, dmax 166, min_ncol 439, C=168 (max 438), a=4, v0=93, input 809 o,
  select 590 o; 438 rejected, 439 builds. Lab at nCol=439 with a `PROT_READ` zero page at
  `0x275268100`: READONLY VACUUM, one 1024-o overflow (`src_head` = S[1024:1056]), `pIdxSelect`
  geometry OK (`aVar=aOp+0x380`, nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3), `NBEXP=0`
  (2 `NBSEEK` expmask=0, `rc=100 val=2 iPg=1`), but `out` (1024 o) is allocated **after** the
  live `aOp` → `out+1024` is a fresh chunk: the overflow misses the `aOp`, no `NBOP`,
  `aVar[0].db` stays normal, `VACUUM` rc=0, `pwn` 3 rows (normal). The 1024-bin free-list order
  changes with schema size (`growOpArray` 1000-o aOps vs `sqlite3Fts5BufferSize` 1024-o out):
  adjacency `out = aOp−1024` holds only for nCol ≤ 168 (control nCol=168: overflow hits the
  `aOp`, `NBOP` `Integer(73) p1=2 p2=1` + `ResultRow(86) p1=1 p2=1`, final
  `aVar[0].db=0x600000000000`, `VACUUM` rc=0, `pwn` 3); nCol 169–178 hits another live aOp;
  ≥ 180 fresh chunk; dummy tables/views and nCol 439..1993 fail; 3.55.0 rejects. Limits:
  simulated XZone, slide 0 (12-slide sample: 5 encodable), only 10 dsc dylibs.
- **7 SQLite CVEs (15–30 Dec) in 27.3 and the READONLY VACUUM** (`agents/cve-1226`). All 7
  present in the 3.54.0 base (Apple fork generation); fixes trunk-only after 3.55.0. PoCs
  replayed under ASan 3.54.0: 152923 `heap-use-after-free` `sqlite3Fts5PoslistNext64`;
  161338/161339 `stack-overflow` (re-entrant flush; `bInSync` absent in 3.54.0); 162305 `SEGV`
  `0x41414155` via `rtreeUpdate`; 162306 `heap-use-after-free` `fts5VocabResetCursor`; 162307
  `heap-buffer-overflow` WRITE 1 `fts3TruncateNode`; 162312 `heap-buffer-overflow` READ 200003
  `jsonEachColumn`. 27.3: **152923 absent** (dismantled `fts5ApiCallback` tests only `ePlan`
  0/3, no `csrflags+0x50`), **161339 absent** (`fts5TripCursors` `cmp w9,#1` only, skips
  `FTS5_PLAN_SOURCE` 2), **162306 absent** (`fts5table` literal absent); 161338/162305/162307/
  162312 probably absent (dates after 27.3/27.3.1, `Fts5Config` = 3.54.0 for 161338).
  Reachability: 152923 already reached (`sqlite-leak`: `highlight()` output = text with tags,
  not a pointer); 161338/161339/162305/162306 plausible via triggers (UAF read / crash); 162307
  probably not (needs a shadow-table view after DROP); 162312 not (`PRAGMA hard_heap_limit`,
  per-process connection pointer). Verdict: no write, no flow control, no new leak demonstrated.
- **Real XZone geometry and `free(vtab)` sensitivity** (`agents/xzone-geo`, 77 lab + 14 source
  + 25 static checks). libmalloc `main` source + 27.3 `libsystem_malloc.dylib` (`94db2418…`,
  libmalloc-886.60.6): bins 16..32768 then 16 KiB multiples; tiny (≤ 4096) = 16 KiB chunk,
  **per-chunk LIFO free list**, fresh chunks block 0 then increasing, **zero-on-free ≤ 1024**
  then cookie + PAC link, first 16 bytes zeroed at alloc; small (≤ 32768) = 64 KiB chunk,
  out-of-band bitmap, smallest block first; **thread cache only for block ≤ 256**, LIFO,
  activated after 16384 allocations or 256 contentions in 1000 ms, no fixed capacity; binary
  checks `cmp x8,#0x100` before the thread-cache path (`__xzm_xzone_malloc_tiny` 0x1805492e0)
  and `cmp x24,#0x400` + `bzero` (`__xzm_xzone_free_freelist` 0x18056a388).
  `_sqlite3_db_copy_compact` 27.3: after `VACUUM INTO`, 8 calls (`sqlite3_open_v2`,
  `PRAGMA journal_mode=wal`, `PRAGMA user_version`, `sqlite3_close`). Lab 8 variants:
  base/zero-off/magazine ≥ 32 → first class-80 allocation after the VACUUM (`Btree` 72 o via
  `sqlite3MallocZero ← sqlite3BtreeOpen ← sqlite3_open_v2`) reuses the vtab block; FIFO/magazine
  full (K=1, 8) → another block, vtab block recycled later by internal allocations; **all
  variants: order CONCAT80 < RESETALL < XDISCONNECT < FREEVTAB < CONFIGFREE < VACUUM end rc=0,
  no attacker SQL after the free → `free(vtab)` → `concat` still closed by timing**. Limits:
  activation thresholds from source `main` only; `sizeof(Btree)=72` measured in 3.54.0; no
  iPhone.
- **Public watch 1 Jan evening** (`agents/web-watch-0107`, 77 checks, 58 URLs). No 27.3.2 /
  27.4 beta 2 / 27.4 beta 3; latest 27.3.1 (24C101, signed), beta 27.4 b1 v2 (24D5036l);
  27.2.1 no longer signed. CVE-2026-145459: no new commit/write-up/bypass (acheong08 23/12,
  tc4dy 25/12; `Ping-2o/duper-cves` confirms the backupd/BackupAgent2 5-folder filter; no
  kernel/libsqlite3 change). `d0wnp0ur`: no change, ≤ 27.2.1, 27.3/27.3.1 protected. Terminus:
  two PRs on 1 Jan (#68 iPhone14,6 24A5408d offsets 'with help from AI', unvalidated; #69
  iPhone18,3/24A446 KRW validated on 27.0.1); main still 27.0–27.2.1. Liter8 v0.4.2: tethered
  Mac+USB, A13 only, 27.3/27.3.1/27.4b1 profiles experimental and never booted. Facet 0.4.12 ≤
  27.2.1; Cyanide/TrollStore/SPTM/hotd0g unchanged. Two more SQLite CVEs (30/12):
  **CVE-2026-162672** (bypass of `SQLITE_DBCONFIG_DEFENSIVE` via `tabIsReadOnly()`: a trigger
  on a foreign-key cascade of a virtual table can write FTS4/FTS5/R-Tree shadow tables; fix
  `d2708a67f8a1`, absent from 3.55.0; to check statically in 27.3) and **CVE-2026-162442**
  (unchecked recursion in `sqlite3ExprCodeGeneratedColumn`, DoS on 3.55.0); no 3.55.1/3.56.
  No public jailbreak/TrollStore for 27.3.1/A15. **Not changed**: no code execution, no
  signature bypass, no root file with chosen content, no persistence.

### 2.24 Wave 34: CVE-2026-162672 fix absent in 27.3 but no new primitive (VACUUM clears `Defensive`, FK cascade blocked); Issue 4 forged frame without a known `db` address: NO (unconditional `aVar[0].db+0x338` read); zero-page candidates encodable at nCol ≤ 168: 7 480 addresses, 4.1 % of slides, lab frame executes with a dsc address at nCol 160–168; nCol 439 adjacency still not restored; watch 2 Jan: no change except the 162672 mechanism and Cyanide beta 12; 2 Jan 2027 (lab + static + web)

Lab Linux x86_64 (SQLite 3.53.0 patched to Apple geometry + simulated XZone, 3.54.0 ASan,
3.55.0 control) + static analysis of `libsqlite3.dylib` 27.3 (`9e269802…`, identical 27.3.1)
and of 159 dsc 27.3 images + web; no iPhone test (directive `d367d03`). Four sub-agents, all
`run_all.sh` re-run exit 0 (96 web / 30 static + 19 lab / 30 + 25 / 36 checks).

- **CVE-2026-162672 in 27.3 and the READONLY VACUUM** (`agents/cve-162672`, 30 static + 19 lab
  checks). Fix trunk `d2708a67f8a1` **absent confirmed by disassembly**: `sqlite3IsReadOnly`
  (`0x19e895d78`; string `"table %s may not be modified"` `0x19e93f076`, xref `0x19e895eb8`) —
  the shadow branch (`TF_Shadow` 0x1000) tests `db->flags` bit 28 (`SQLITE_Defensive`
  0x10000000), `db+0x250` (`pVtabCtx`), `db+0xdc` (`nVdbeExec`), `db+0x234`/`+0x258`
  (`nVTrans`/`aVTrans`) = `sqlite3ReadOnlyShadowTables` of 3.54.0/3.55.0 inline; the added
  `pParse->pToplevel != 0 && Defensive` test (`[x0,#0xa0]`) is absent from that branch (only
  read in the vtab branch `0x19e895dd8`). `sqlite3RunVacuum` (`0x19e84b738`): flags
  `(saved & 0xFFFFFF8EEFFFADFE) | 0x7000000201` → **clears `Defensive`, `ForeignKeys`,
  `ReverseOrder`, `CountRows`**; sets `WriteSchema|IgnoreChecks|Comments|AttachCreate|AttachWrite`.
  Open defaults (`0x19e790be0`) `0x70E44484F0`: **`ForeignKeys` OFF**; `Defensive` added
  conditionally by Apple's wrapper (config & 0x180, string `apple.private.sqlite.defensive`).
  Lab: the forum PoC fires under `defensive=on` on 3.53.0/3.54.0/3.55.0 (`DELETE FROM ft` → FK
  cascade `c.x → ft_content` → trigger → `UPDATE ft_config` = 31313; without cascade refused;
  FK off → no cascade). In the READONLY VACUUM with `defensive=1` on the connection: a
  `vacuum_db` trigger (row `type='index'`, `rootpage=0`) writes `ft_config`/`ft_docsize`/
  `ft_data` (`SHADOW-OK`, 3.54.0 and 3.55.0) — **because the VACUUM clears `Defensive` itself,
  not the CVE**; the CVE's FK cascade does not fire in the VACUUM (`FK-NO555`) because the
  VACUUM also clears `ForeignKeys`. Verdict: **no new primitive** — the crafted-base shadow
  content is already chosen offline, and outside the VACUUM the CVE needs `foreign_keys=ON`
  which the host does not set and no smuggled SQL/trigger can set. CVE-2026-162442 not studied
  (3.55.0 only per the watch).
- **Issue 4 forged frame without a known `db` address: NO** (`agents/db-free-frame`, 30 + 25
  checks). Three `Mem.db` dereferences on **two Mems**: (a) `sqlite3VdbeMemSetStr`
  (`0x19e793110`) on **`aVar[1]`** (bind_blob `term<=?`) reads `db+0x88` `aLimit[LENGTH]`
  (`0x19e79313c`); (b) if `nByte > aLimit`, inlined `sqlite3ErrorToParser` reads `db+0x158`
  `pParse` (`0x19e793430`) and, if non-null, **writes** `pParse->rc` +0x18 / `nErr` +0x34
  (`0x19e79343c/448`); (c) `releaseMemArray` in `sqlite3VdbeClearObject` reads
  `aVar[0].db+0x338` `pnBytesFreed` **unconditionally for `nVar=2`** (`0x19e8067a4/7a8`;
  `nVar==0` is the only escape, not controllable: `pIdxSelect` has `nVar=2`). `aVar[0].db` is
  never read at `+0x88`/`+0x158`; `aVar[1].db` never at `+0x338`. Hence `db = 0` or invalid
  cannot execute the forged program. `aVar[1].db=0` would remove (a)+(b) semantically but the
  varint walk drops to −203 → needs nCol ≥ 204; lab nCol=204: valid frame, neighbour fresh,
  0 `NBOP`. Content relaxed: (c) needs only a mapped readable address (value at `+0x338`
  free: page `0x00` → ZERO, `0x01` → SET, both `NBOP` 73/86, `VACUUM` rc=0, `pwn` 3); (a)+(b)
  need `aLimit ≥ nTerm` (page `0x01`: `iLimit=16843009`, no `pParse` read) or `pParse=0`
  (zero page); a `0xff` page crashes (write to `pParse+0x18`). Minimum: a known readable
  address for `aVar[0].db` and `aVar[1].db` (the zero page is no longer strictly required).
  `db = vtab+K` (leaked `Fts5Table*`): hypothesis only (20 000 random pointers/family:
  16-aligned `0x600000000000+` 0, 256-aligned heap 2.94 %, dsc 0.01 % encodable at nCol ≤ 168).
- **Zero-page address encodable at nCol ≤ 168** (`agents/zero-geo`, 36 checks). Good addresses
  at nCol ≤ 168 (the only range where the lab overflow reaches the live `aOp`): exactly
  **7 480**, form `(B<<32)|0x81000000|(b2<<16)|(b1<<8)|b0`, B=1..5, canonical tokens `00..7f`
  and `81 XX` ≤ 169; 90 cells of 16 KiB; min_ncol 131..139. Static bands reachable by a
  16 KiB-aligned slide ≤ 0x30000000: only `[0x180000000, 0x181130001]` and
  `[0x251000000, 0x281120001]`; `A0`, `libsqlite3` and `Foundation` are outside. Scan of 159
  dsc 27.3 images: 1 949 zero runs ≥ 0x340; **2 021 / 49 153 slides (4.1 %)** have a candidate
  (`data/slide_candidates_168.txt`; e.g. `libobjc.A.dylib` `__TEXT` static `0x180448000` +
  slide `0xbb8000` → `0x181000000`). Lab 3.53.0-patched + simulated XZone, nCol=168, zero page
  `PROT_READ` at `0x181000000`: one 1024-o overflow, live neighbour = `pIdxSelect` `aOp`,
  `NBOP Integer(73) p1=2 p2=1` then `ResultRow(86) p1=1 p2=1`, `NBEXP=0`, `VACUUM` rc=0,
  `aVar[0].db=0x181000000`, `pwn` 3 rows; same with `0x281000000` at nCol=160; sweep 131..168:
  **only 160..168 execute** (131..157 `out = aOp+1024` fresh; 158–159 hit another live `aOp`).
  nCol=439 (`0x275268100`): **not restored** — free list before `aOp` is `[1,2]` (vs `[1,3,2]`
  at 168), 231 schema variants give no `NBOP`; at 439 the good set (3 185 560 addresses)
  would cover 14 529/49 153 slides (29.6 %). Limits: slide range/step assumed (0x4000,
  ≤ 0x30000000), 159 of ~2 000 images, single-thread simulated XZone, window 160..168 is
  model-specific; runtime use needs a **dynamic payload** in the same VACUUM (leak `pModule`
  via `dyn-read` → slide = `pModule_runtime − pModule_static`; build the 8 bytes/poslist in
  SQL) — not demonstrated.
- **Public watch 2 Jan morning** (`agents/web-watch-0108`, 96 checks, 77 URLs). No 27.3.2 /
  27.4 beta 2; 27.3.1 and 27.3 signed, 27.2.1 unsigned. CVE-2026-162672: mechanism read in
  SQLite forum `ef72949a5d` + patch (tabIsReadOnly + `nVdbeExec` exemption inherited by the
  user trigger; fix adds `pToplevel!=0 && Defensive`; tests `shadowname.test`; public PoC =
  the forum; trunk only, not KEV). CVE-2026-162442 only 3.55.0 (`EXPR_DEPTH` counter);
  162312 ≤ 3.55.0 (`PRAGMA hard_heap_limit`). Trunk active 30 Dec–2 Jan (OOB read `fts3
  snippet()` `6d55f501ce`, etc.); still no 3.55.1/3.56. Cyanide **beta 12 (2.0.14)** and
  `beta-12-dynamic-diag` released 1 Jan (correction of wave 33 watch) — still 27.0–27.2.1
  only. 145459 unchanged; Terminus main unchanged, PR #69 still open, no 27.3 PR;
  `d0wnp0ur` ≤ 27.2.1 (Ostorlab: two compromised sites active 1 Jan); Liter8 v0.4.2, Facet
  0.4.12, TrollStore 17.0 max, SPTM 27.0.1 unpublished, iCloud claim unverified. No public
  jailbreak/TrollStore for 27.3.1/A15. **Not changed**: no code execution, no signature
  bypass, no root file with chosen content, no persistence.


---

## 3. Hypotheses and unverified leads

| Lead | Why it is plausible | What is missing |
| --- | --- | --- |
| 1 Dec 2026 Issue 4 generalised (`fts5PoslistOffsetsCallback detail=column`) as a VDBE program writer **on 27.3** | Demonstrated in lab 3.54.0 (wave 31): 128-column FTS5 table, 120-column colset, 792-o poslist → S=2024 o; the 1000 o past the 1024-o `out` block overwrite the live `pIdxSelect` `aOp`; first `seek` auto-reprepares (old `aOp` freed → reused by `out`, new `aOp` next door); second `seek` with forged `aVar[0]={u.i=1, flags=MEM_Int}` does not expire → `Integer`+`ResultRow` run (rc=100 val=2, `pwn` 3 rows; `p1=4` → val=4, 2 rows; `Halt` → rc=101); naive zero `aVar` → reprepare, 0 forged opcodes | Wave 34: a frame with no readable `db` is impossible (`aVar[0].db+0x338` read unconditionally for `nVar=2`); 7 480 zero-page addresses are encodable at nCol ≤ 168; a dsc zero page (`0x181000000`) executes the frame in lab at nCol 160–168, but only 4.1 % of slides are covered and the frame must be built per boot from the slide leak (dynamic payload not yet demonstrated); real XZone geometry/order in BackupAgent2 |
| Arbitrary free → chosen-content SQL reallocation → forged VDBE program executed **on 27.3** | Demonstrated in lab (XZone arena): free of a 2400-o `aOp` (class 2560) by an `aColName` `Mem` → `SELECT X'…' || ''` reuses the block → the `Vdbe` runs forged `Integer`/`Function`/`ResultRow`/`Halt` (native probe called, `col0=0x777`). Wave 31: `concat(X'<250 o>')`, `group_concat`, `upper`/`lower`/`hex`/`replace` give SQL-chosen content in class 256 outside lookaside (`sqlite3_malloc64(251..256)`); `concat(X'<79 o>')` gives class 80; `vtab:%p` leaks the class-80 `Fts5Table*`; `free(vtab)` + `concat` reclaims it in lab; fixed pointer graph `Fts5Table+0x18 → Fts5Config → db → db+0x08 pVdbe → Vdbe+0x88 aOp` | On 27.3: no leak of `Vdbe*`/`aOp*`/`Fts5Config*` (only `Fts5Table*`, class 80); `dyn-read` reads one varint at `vtab+K` per VACUUM and cannot follow a heap pointer across backups (`pConfig` changes per process, 256-aligned → low byte 0); free-then-alloc inside one backupd VACUUM and dynamic payload not shown; `xSFunc` is PAC-signed |
| Issue 4 frame on Apple 27.3 geometry (3.53-era source) | Wave 32: `S=2048` frame (`nCol=160`, `Mem` 64, `aVar=aOp+0x380`, opcodes 73/86/72) executes in a 3.53.0-patched lab (0 reprepare, `NBOP` 73/86, `val=2`, `pwn` 3 rows; `p1=4` → 2 rows; `halt` → rc=101; `naive` also runs); the dylib was built from 2026-04-09 source and `vdbeUnbind` expires unconditionally on `expmask`; probe: 3.53.0 has `expmask=0` for the exact `pIdxSelect` SQL | `expmask=0` must be confirmed on the dylib / Apple planner (inferred from 3.53.0 + static); real XZone geometry/order in BackupAgent2; frame still limited to pointer-free opcodes. Wave 34: lab execution with a dsc zero-page address at nCol 160–168 (`0x181000000`); per-boot dynamic payload + slide leak still to build |
| Issue 4 frame with a per-boot dsc zero page (slide from the `pModule` leak) | Wave 34: 7 480 addresses are encodable at nCol ≤ 168; 2 021/49 153 slides (4.1 %) have a static zero run ≥ 0x340 in the two reachable dsc bands; the 3.53.0-patched lab executes the forged frame with `0x181000000` at nCol 160–168 (`NBOP` 73/86, `VACUUM` rc=0, `pwn` 3) | A dynamic payload built in the same VACUUM: leak `pModule` (`dyn-read`), compute the slide, select the zero-page candidate, build the `Mem.db` bytes / poslist in SQL; 159 of ~2 000 dsc images scanned; XZone simulated |
| 7 new SQLite CVEs (15–30 Dec 2026, fixed trunk only, “through 3.55.0”) as leak/primitive leads | Watch 1 Jan: 152923, 161338, 161339 (FTS5 `highlight()`/`ORDER BY rank` UAF / heap disclosure), 162305 (R-Tree), 162306 (`fts5vocab`), 162307 (FTS3/4), 162312 (JSON `json_each`/`json_tree`, connection-pointer leak) | Static check in the 27.3 dylib; reachability in the READONLY VACUUM unknown |
| Second 1 Dec report Issues 2A and 6 as primitives in the READONLY VACUUM | Fixes absent from 27.3 (static, wave 31): `fts5StorageDeleteFromIndex`/`FindDeleteRow` step without `bLock` (`Fts5Config+0xb8`); inline `fts5StructureMakeWritable` has no `nByte==0` skip and `*pp = pNew` sits outside `if(pNew)`. Lab 3.54.0 ASan: Issue 2A `heap-use-after-free` (rtreecheck → `fts5StorageDeleteFromIndex`), Issue 6 `heap-use-after-free` (88-o structure, `fts5VocabResetCursor`); non-ASan SIGSEGV (2A) / silent corruption (6) | UAF read / DoS only in lab; no write, no address leak; Issue 2B and Issue 3 (DBSTAT) not reached in the VACUUM |
| Second 1 Dec report: Issue 4 (bytecode() `p4` UAF read) for a SQL-visible heap leak or controlled pointer | Reached in `VACUUM` READONLY (ASan); the freed 16-o P4 block is reused by a chosen 14-o string (`hex(zeroblob(7))`) in the same request; 5A/5B/1 are UAF reads or DoS only | Only 1 byte stored in `pwn` and its value varies (heap metadata, no stable address); no pointer / write primitive; Issue 1/5B non-ASan = SQL error / SIGSEGV |
| Arbitrary free from a corrupted `aColName` `Mem` (`szMalloc`/`zMalloc`, `sqlite3DbNNFreeNN`) | Measured in lab 3.54.0 (same-size and SQL allocations reuse the freed block); the 57-o overflow covers all fields; entry ≥ 1 needs no `db` | Needs a known live-object address and class reuse under XZone/27.3; which target object (Fts5Table, Fts5Config, Vdbe) gives a chosen-content overwrite or a leak |
| Second 1 Dec report: issue 4 (UAF read in `sqlite3VdbeExec` via `bytecode()` + `DISTINCT`), issue 5B, issue 1 (`AFTER UPDATE` trigger) | Fixes absent from 27.3 (issues 4/5 static; 8 PoCs fire on 3.54.0); issue 4 is SELECT-only | Test reachability in the `VACUUM` READONLY flow; look for a SQL-visible heap leak or reuse of the freed P4 text |
| `17ca6256` (open on 27.3) + `type='index'` trigger smuggling + `aColName`/`Mem.xDel` with a copied `paci0` slot | Mechanism demonstrated in lab with a contiguous-arena XZone model (settings from the public trace): 57-o overflow → `Mem.xDel` → `fn(Mem.z)` with a chosen `z` | Arena model and settings are an assumption; real 27.3 heap geometry not measured; same `fn(z)` class (no `dlopen`, no code exec) |
| Public CVE-2026-145459 reproduction (23 Dec 2026, VM 27.2.1) applies to 27.3 and gives more than our lab chain | Same VACUUM + FTS5 bug family; the public chain reaches BackupAgent2 root (uid=0) on a VM: `type='index'`/`CREATE TRIGGER` schema rows, 57-byte `fts5MergePrefixLists` overflow into a `aColName` `Mem` array, `Mem.xDel = paci0(dlopen)` | Check 27.3 for the cited fix `17ca6256` (1 Dec batch) and the 9-item 1 Dec report; transposition to a real iPhone (AMFI refuses the ad-hoc dylib, `paci0(dlopen)` is a VM-computed signed pointer; real slide leak and a copyable signed slot needed); lab re-test |
| CVE-2026-145459 is a backupd SQLite smuggling/RCE chain | Apple's wording (malicious SQLite DB, folder restriction) matches the backupd compaction path; the lab proves SQL execution from a crafted DB on READONLY compaction; on-device SQL execution confirmed 23 Dec 2026 (benign `SELECT 42` through an encrypted local backup) | An arm64e exploitation primitive (heap grooming, ASLR/PAC) and code execution; `xParseCell` is checked (`blraaz`), no plain `blr` in `libsqlite3`; lab-only 4-byte absolute write via the `aData` low32 pivot; no proof that CVE-2026-145459 used this technique |
| Apple's SQLite 3.53.0-era fork gives a memory-corruption chain in backupd | Bugs fixed upstream May–Dec 2026 are present in Apple's April fork: FTS5 2,056-byte write (`fce5d43893`), XZone-adjacent `Fts5Data` overwrite with a read primitive (CVE-2026-154740), R-Tree UAF, trigger DML during VACUUM, schema-load UAF | An arm64e write/flow-control primitive, PAC work, a full chain and an on-device validation; no proof that CVE-2026-145459 used this path |
| Kernel fixes in 27.4b1 apply to 27.3 | IOHID/SEP closed as unreachable (`agents/hid-sep-reach`), bridge-MAC-NAT only with active bridge (`agents/kernel-nday`); PF_KEY entitlement gate added in 27.4b1 at attach `0xa729358`→`0xa7db95c`, absent in 27.3 — post-root surface, parser unaudited; VFS `file-unencrypt-access` likewise post-root (`agents/kernel-274-c10-c4-c7`); sandbox `__const` +8,208 o = builtin daemon-profile literals, no app-profile loosening demonstrated, full token decode open | Reachability from an app/sandbox and PoC not shown |
| CoreTrust/AMFI changes in 27.4b1 are security fixes | CoreTrust grew in previous security releases | Identify the changed logic; check whether 27.3 is affected |
| TXM QA-automation/PCC strings are reachable from userland | **Closed statically 27/12** (`agents/sptm-txm-runtime-273/RAPPORT.md` §5): `enqa` → QA getter `0x1703a88c` (sole caller secure-init), decideur `0x17033a6c` (8-step priority incl. `policy+0x2ce` force byte with **no writer found**), mode from DT (`cs-system-policy`/`darwinos-security-environment`/`model`), writable-debug consumer requires devmode **and** `com.apple.private.cs.debugger` + clean address-space flag. No sandbox writer for `enqa`/`policy+0x2ce`/mode. |
| `Mem.db` = static zero page in the Issue 4 frame | Wave 32: `aVar[0].db` only read (3 reads), `PROT_READ` zero page works; candidate zero zone `A0 = pModule+0x310` | **Closed in wave 33**: true FTS5 varint `E4 01` = 12801 (not 228) → `A0` needs nCol ≥ 25679 while Apple `MAX_COLUMN=2000` → max 1993 (1993 accepted, 1994 rejected); all 5 libsqlite3 zero candidates need > 1993; replacement `0x275268100` (`libsystem_kernel` zerofill, slide 0) encodes at nCol=439 but the lab overflow misses the live `aOp` for nCol ≥ 169 (free-list order; adjacency only ≤ 168); only 10 dsc libs scanned; slide not modelled |
| CVE-2026-162672 (SQLite `SQLITE_DBCONFIG_DEFENSIVE` bypass, 30 Dec) | Trigger through a foreign-key cascade of a virtual table can write FTS4/FTS5/R-Tree shadow tables despite DEFENSIVE; fix trunk `d2708a67f8a1`, absent from 3.55.0; our chain already uses triggers and FTS5 shadow tables in `vacuum_db` | **Checked wave 34**: fix absent confirmed statically (`sqlite3IsReadOnly` 0x19e895d78 has no `pToplevel != 0 && Defensive` test); but no new primitive — the VACUUM clears `Defensive` itself so a `vacuum_db` trigger can already write shadow tables, while the FK cascade does not fire in the VACUUM (`ForeignKeys` cleared; OFF by default, cannot be set by SQL/trigger) |
| hotd0g can be extended to `Library` | The sandbox extensions come from VoiceShortcuts; `Library` paths appear in the inode map | **Confirmed 23 Dec 2026**: `fid=` with Target Path `/private/var/mobile/Library` gives token `read-write` and lists 209 entries (`AppleMediaServices` read failed EPERM). **Write confirmed 24 Dec 2026**: after the `fid=` grant, `test db@target: write ok=true … /private/var/mobile/Library/testc_leak.db exists=true size=28672 writable=true` (before the grant: `errno=1`). Missing: SMS sub-paths, XPC service audit; cleanup of the Media/Library test copies pending |

---

## 4. Ruled out or deprioritised

- **N-day on 27.3 from bugs fixed in 27.3** (CVE-2026-132409, -145402, -145396, -113926, …):
  fixed on our version; only relevant for an iPhone 11 on 27.0.
- **Downgrade to 27.2.1**: no longer signed.
- **`worse_query`**: fixed in 27.3 beta 2.
- **`TrollStore27` fork**: no new exploit; installation via SideStore/AltStore re-signs the
  bundle, which removes the forged signature the helper needs; AMFI main-binary requirement not
  met; error 181 not handled.
- **`fts3_tokenizer` as a direct arbitrary-call primitive**: blocked by PAC (`blraaz`, key IA);
  only signed-pointer reuse is conceivable. Keep as leak/JOP helper.
- **FTS5 overflow as a direct reliable RCE (old view)**: the exact iOS allocator has no slack
  for `nSpace`, and the lab now reaches a neighbouring `Fts5Data` header under a simulated XZone —
  but only a varint read primitive is demonstrated; no write/flow control, no arm64e exploit.
- **`TrollStore27`-style "installer already signed with the bug"**: circular.
- **`TrollStore27` fork (21 Dec 2026)**: claims 27.x via CoreTrust but its build references the old CVE-2023-41991 → unreliable, no independent evidence (web watch 28 Dec).
- **Terminus (Revealer Project) on 27.3 / iPhone 13 Pro**: source public (25 Dec) but supports iOS 27.0–27.2.1 exact device/build pairs only (corrected in 27.3); no SPTM bypass for A14+; 27.2.1 no longer signed.
- **Calif's 0-click AirDrop chain on 27.3**: real (first step CVE-2026-114015) but PDF, sandbox-escape and kernel steps are private; no code public.
- **Bug 49 for the chain**: under XZone the overflow is absorbed by the sibling `aaOut` buffer (0/320 live neighbours) and its var-int stream cannot encode an opcode slot (prefix swap only) → closed (wave 27, §2.17).
- **1 Dec Issues 2, 5, 6A as chain primitives**: Issue 2 = 1 o (value 0/1 only, no leak), Issue 5 ≤ 116 o, Issue 6A ≤ ~21 o → too weak vs `fce5d43893`/Issues 3–4 (wave 29, §2.19).
- **1 Dec Issues 7 (R-Tree UAF) and 8 (`sqlite_drop_column`) in the READONLY VACUUM**: not reachable (8 negative montages; `execSql` runs only `CRE…`/`INS…` rows, DDL forbidden in triggers, R-Tree vtab absent from `vacuum_db`; wave 29).
- **SQL-readable leak through a falsified `aColName` `Mem` (`MEM_Str|MEM_Term`)**: the C API `sqlite3_column_name` returns it, but no SQL code path reads `aColName` (wave 29, `memxdel-lab`).
- **`paci0(dlopen)` + ad-hoc dylib as a stock route**: VM-only — the IA-key signature cannot be computed without the key, `dlopen` is not among the 5 440 portable slots, and AMFI refuses ad-hoc dylibs; with a copied `paci0` slot the result is only `fn(z)` (`unlink`/`rmdir`/`mkdir`/`open`), not code execution (wave 28, §2.18).
- **Issue 3 (`fts5PoslistFilterCallback`) as a VDBE program writer**: motif `[b0 b1 01 80 80 80 80 c]` (2 free bytes + column index); 40 = 5×8 → identical slots; `p5=0x8001`, `p2<0`, `p1=p3≥0x808080`, `p4` never plausible → no useful opcode (wave 30, §2.20).
- **Issue 4 PoC motif `[05 ff×9]` as a VDBE program writer**: opcode `0x05`/`0xFF` only (wave 30, §2.20).
- **1 Dec Issues 3–4 as a chain primitive in the PoC montage**: the overwritten `pIdxSelect` `aOp` is never re-executed; crash in `releaseMemArray(aVar)` (wave 30, §2.20).
- **Second 1 Dec report Issues 1, 4, 5A, 5B as write/leak primitives in the READONLY VACUUM**: UAF read of 1 byte (heap metadata, no stable address) or DoS; no write, no SQL-visible pointer (wave 30, §2.20). The two remaining issues of that report, 2A and 6, are also UAF read / DoS only (wave 31, §2.21).
- **"Issue 4 generalised as a VDBE program writer" as theory**: no longer theory — demonstrated end to end in lab (wave 31, §2.21); what remains is the 27.3 transposition (readable `db` address, real heap geometry, Apple opcodes).
- **"No SQL allocation of class 256 outside lookaside" as the blocked link of `arbwrite-xz`**: lifted — `concat`/`group_concat`/`upper`/`lower`/`hex`/`replace` (`sqlite3_malloc64`, wave 31, §2.21); `printf`/`quote`/`X'…'||''` stay in lookaside.
- **`dyn-read` to follow `vtab → pConfig → db → pVdbe → aOp` across backups**: one varint per VACUUM at `vtab+K`; `pConfig` is a heap pointer (ASLR per process, 256-aligned → low byte 0); no chained read in a single VACUUM demonstrated (wave 31, §2.21).
- **`free(vtab)` → `concat(X'<79 o>')` inside the same backupd VACUUM**: closed for timing (wave 32, §2.22) — the free is done by `sqlite3ResetAllSchemasOfConnection` at the end of `sqlite3RunVacuum`, after all attacker SQL; the first class-80 allocation after it is `Btree` (72 o) on the reopened output; no pure-SQL early free. Only the positive control (`DROP TABLE ft` then `concat` on the same connection) reclaims the block with chosen content.
- **`aVar[0].db` needing a known writable/readable address as an absolute blocker**: qualified (wave 32, §2.22) — the minimal path only reads `+0x88`, `+0x158`, `+0x338`, never writes; a `PROT_READ` zero page works in lab; candidate static zero zone `A0 = 0x1e4154c08 = pModule+0x310`; remaining is encoding `A0`'s bytes in the Issue 4 varint stream.
- **Issue 4's forged `aVar[0]` trick as required on 27.3**: not applicable to the 3.53-era Apple code (wave 32, §2.22) — `vdbeUnbind` expires unconditionally when `expmask` is set, and the exact `pIdxSelect` SQL has `expmask=0` in 3.53.0, so no reprepare occurs and the naive control also executes (caveat: Apple planner inferred from 3.53.0).
- **27.3 `libsqlite3` as an October-3.54.0-base fork**: the dylib reports `3.54.0` but its source-id is `2026-04-09 12:25:13 …73aapl` (same day as 3.53.0), with 3.53.0 opcode numbers and no `smimask` (wave 32, §2.22).
- **Encoding `A0` via `nCol ≥ 227` in the Issue 4 frame**: ruled out (wave 33, §2.23) — the real FTS5 varint `E4 01` is 12801 (not 228; `putvarint(228)` = `81 64`); `A0` needs nCol ≥ 25679 while Apple `MAX_COLUMN=2000` gives max 1993; all 5 libsqlite3 zero candidates need > 1993. Replacement `0x275268100` needs nCol=439, builds and overflows in lab, but the 1024-bin free list puts `out` after the live `aOp` for nCol ≥ 169 (adjacency only nCol ≤ 168) → forged program not executed.
- **7 new SQLite CVEs (15–30 Dec) as new primitives**: no write, no flow control, no new leak demonstrated (wave 33, §2.23) — fixes absent (3 verified statically: 152923, 161339, 162306; 4 probably absent); 152923 already an oracle; 161338/161339/162305/162306 at best UAF/crash via triggers; 162307 and 162312 not reachable in the READONLY VACUUM.
- **`free(vtab)` → `concat` under the real XZone model**: still closed by timing (wave 33, §2.23) — tiny LIFO, zero-on-free ≤ 1024, thread cache ≤ 256 only (activation 16384 allocs / 1000 ms), 8 allocator variants; in every variant no attacker SQL runs after `FREEVTAB`.
- **CVE-2026-162672 as a new primitive (wave 34, §2.24)**: closed — the fix is absent from 27.3 (`sqlite3IsReadOnly` 0x19e895d78) but inside the READONLY VACUUM shadow-table writes already work because `sqlite3RunVacuum` clears `Defensive` (and `ForeignKeys`); the FK cascade of the PoC cannot fire in the VACUUM (`ForeignKeys` cleared; OFF by default and no smuggled SQL/trigger can set it); outside the VACUUM the shadow write needs the host to enable `foreign_keys`. No new primitive; 162442 is 3.55.0-only.
- **Issue 4 forged frame without a known readable `db` address (wave 34, §2.24)**: closed — `releaseMemArray` reads `aVar[0].db+0x338` unconditionally for `nVar=2`; `db=0`/invalid crashes; `aVar[1].db=0` needs nCol ≥ 204 and loses the `aOp` adjacency.
- **Restoring the `out = aOp−1024` adjacency at nCol ≥ 169 (439) (wave 34, §2.24)**: not found — 231 schema variants, free-list order `[1,2]` vs `[1,3,2]` at nCol=168.
- **Static zero address `A0 = pModule+0x310` for `aVar[0].db` (wave 34, §2.24)**: superseded — 7 480 addresses are encodable at nCol ≤ 168 (two dsc bands only, 4.1 % of slides with 159 images); a dsc zero page (`0x181000000`) executes the frame in lab at nCol 160–168; what remains is a per-boot dynamic payload (not demonstrated).

---

## 5. Tracks and next steps

| # | Track | Next concrete step | Status |
| --- | --- | --- | --- |
| 1 | **Kernel / SPTM / PAC / userland (main goal)** | Check reachability of the IOHIDFamily / AppleSEPManager / network candidates and build PoCs; analyse the shared SPTM routine `0xfffffff0270d4138` and its callers; CoreTrust/AMFI 27.3 ↔ 27.4b1 diff | Kernel diff and SPTM tables located (static); no PoC, no exploit |
| 2 | **CVE-2026-145459 chain** | **31 Dec (wave 31)**: forged VDBE program executed in lab from generalised Issue 4 (2nd `MATCH`, `aVar[0]` forged) and Apple 27.3 layout verified (`VdbeOp` 40, `Mem` 64, `aVar=aOp+0x380`, Apple opcodes); SQL class-256/80 allocators (`concat`, …) + leaked class-80 `Fts5Table*` (`free(vtab)` → `concat` reclaims in lab); pointer graph `Fts5Table → pConfig → db → pVdbe → aOp`; Issues 2A/6 of the second 1 Dec report reached (UAF read / DoS only). **1 Jan (wave 32, §2.22)**: Issue 4 frame ported to Apple 27.3 geometry and executed in a 3.53.0-patched lab (`S=2048`, `nCol=160`, `Mem` 64, `aVar=aOp+0x380`, opcodes 73/86/72; 0 reprepare, `expmask=0` in the 3.53.0 probe); `aVar[0].db` is read-only in the path (3 reads) and a zero read-only page works; candidate zero zone `A0 = pModule+0x310`; `Fts5Config`/`Fts5FullTable` layout = 3.54.0 (`t` +0x80); `free(vtab)` → `concat` inside the VACUUM closed (free at the end); watch: `d0wnp0ur` kit in the wild on 27.0–27.2.1, 7 new SQLite CVEs. **1 Jan evening (wave 33, §2.23)**: true FTS5 varint `E4 01` = 12801 → `A0` impossible (needs nCol ≥ 25679 vs Apple max 1993); replacement zero candidate `0x275268100` encodes at nCol=439 but the lab overflow misses the live `aOp` for nCol ≥ 169; 7 SQLite CVEs: fixes absent, no write/flow primitive; real XZone geometry (tiny LIFO, zero-on-free ≤ 1024, thread cache ≤ 256), `free(vtab)` → `concat` still closed by timing; watch: no new iOS/jailbreak, CVE-2026-162672/162442. **2 Jan (wave 34, §2.24)**: CVE-2026-162672 fix absent in 27.3 confirmed statically (no new primitive; VACUUM clears `Defensive`, FK cascade blocked); Issue 4 frame without a known `db` = impossible (unconditional `aVar[0].db+0x338` read); 7 480 zero-page addresses encodable at nCol ≤ 168, 4.1 % of slides covered (159 dsc images), lab frame executes with `0x181000000` at nCol 160–168; nCol 439 adjacency not restored (231 variants). **Next**: dynamic payload for the zero-page frame (slide from the `pModule` leak, bytes built in SQL) or another address/leak path; see §2.6 | SQL execution confirmed on device 23 Dec 2026 (`VERDICT: EXECUTED`, `SELECT 42`); Linux lab: 31–32 o overflow → chosen `Fts5Data` header → varint read; 15,994 o amplified FTS5 overflow; **VDBE opcode injection** + **`OP_SetCookie` 4-byte relative write** + lab RIP control via `MemPage.xParseCell` (x86_64 only: `blraaz` on 27.3, 0 `blr`); **lab two-step pivot → 4-byte write at an absolute address in the heap's high32 window**; CVE-2026-119374 194-byte overflow via trigger; R-Tree UAF (DoS only); **Test C1 run on device 24 Dec 2026: hidden SQL executed, pointer leak NEGATIVE (`fts3_tokenizer` → NULL in BackupAgent2)**; C2 agreed, not run; no arm64e exploit. **26 Dec (waves 16–17, §2.8)**: no ≥3-arg site in the 4 339-target signed universe; stubs resolved (no free `rename`/`dlopen`/`write`); 2 chained gadget calls per VACUUM demonstrated in lab (route B 21 opcodes, 2× `F(a,b)`); `xSqllog` 4-arg hook found (untested); `xFileControl` = 16 vanilla + 8 Apple ops, no free rename/write; FTS5 NEAR CVE-2026-154739 present (1–4 byte write, weaker than fce5); VACUUM recursion CVE-2026-156329 present but unreachable (schema rejected on fresh open); **26 Dec (wave 19, §2.10)**: `OP_SqlExec` = read-only SQL (SELECT/PRAGMA/ATTACH existing DB), Apple SQL surface has no file/exec function or module and no flag pragma; 2 different 4-arg `xSqllog` targets in one VACUUM (22 slots, lab); `aSyscall` hijack = `unlink`/`rmdir`/`mkdir` on chosen path only; `x2` scan negative; **26 Dec (wave 20, §2.11)**: signed return-store dispatcher `_ccrng_schedule_timer_notify_reseed` 0x1d5351ecc (`str x0,[A0+0x20]`), fd capture/reuse chain via `xSqllog`+`xLog` in 22 slots (lab, lab doublures for `R`), `unlink` hijack leaves temp files (random name), BackupAgent2 `toPath` = `/private/var/tmp/backupd-<rand>/<rand>`, one conditional RW reopen for kvs.sqlitedb, `memvfs`/`memdb` VFS reachable via ATTACH URI (read-only), no extension activation; **27 Dec (waves 21–22, §2.12)**: real-`R` chain (`fd` capture + reuse) works at lab but needs **22 opcodes** (19 dwords; slot 21), no montage with two chosen args (enumeration), `SELECT 1` as 2-dword SQL+path, forged TRIGGER row survives `VACUUM INTO` and the plugin's `delete …; vacuum;` on the RW copy of `kvs.sqlitedb` re-runs the payload (second execution, RW connection; `OP_SqlExec` can INSERT/UPDATE/CREATE TABLE IF NOT EXISTS; ATTACH/VACUUM refused; `OP_SetCookie P1=0` pivot only); **27 Dec (wave 23, §2.13)**: the real-`R` fd chain fits in **20 opcodes** (21 with the `[A0−0x30]=0xffffffff` guard) by using a read-only `libsqlite3` SQL string (`PRAGMA user_version`, `page_count`, `schema_version`, `main.cache_size`, `database_list`, `SELECT 1 FROM sqlite_master LIMIT 1`) as both SQL text and `open` path (no text dword; `PRAGMA table_list`/`integrity_check` unusable = 2 hooks); works in the VACUUM context and in the RW trigger copy (without pivot 11/12 strings, with `P1=0` pivot 8/12). Next brick: a chosen buffer/length for the second call (root file with chosen content) or another escalation outside SQLite; **27 Dec (wave 24, §2.14)**: universe-wide static search for a chosen second argument or a `g(fd, buf, N)` write helper = **negative** (328 new dispatcher rows, one new 2-arg dispatcher 0x19e7f6570 whose `x0` is the struct pointer, not `fd`; no fixed-length write helper in the 4 361 targets) — the SQLite chain has reached its ceiling with the current primitives; **27 Dec (wave 25, §2.15)**: four remaining open fork bugs evaluated — CVE-2026-119378 (R-Tree UAF: no block reuse, 2nd-time crash only), CVE-2026-119372 (FTS3 `snippet()` UAF: read-only), bug 28 / `e6289517ea` UAF reuse (0 allocation in the window), FTS3/4 `8a7ca3df4f` (2.15 GB file, DoS) = closed for the chain; **CVE-2026-154742** (FTS5 secure-delete over-read, fix absent in 27.3) reached via forged-trigger `VACUUM main INTO`: `%_data` block of 411 bytes with 130 recycled heap bytes (pointer-like values), SQL-readable in the compacted output — a heap-bytes leak channel, no write/free/code exec; **28 Dec (wave 26, §2.16)**: **bug 49** (`d829805113`, FTS3/FTS4 NEAR) is **open in 27.3** — the 12 Jun guard is present (June batch back-ported), the 18 Dec fix absent → heap overflow of adjustable size (323 o from upstream test 2.2; up to 60 023 o with a forged root, buffer N+68 / copy N+23) and var-int-constrained DB content, via plain read-only `MATCH 'aa* NEAR bb*'` or smuggled VACUUM row; CVE-2026-154742 leak steering: 59 o past a 128-byte `Fts5HashEntry`, length steerable (179…64 139 o), heap pointers only (no code/dsc pointer), complement not replacement; five Dec hardening fixes (5f020403f0, b44d57ea37, 75f378385c, 029446353f; 7e4e637d65 already known) and the 27 Dec docsize over-read (`251a6ce62e`, 1–8 o, no SQL-visible leak) = closed; **28 Dec (wave 27, §2.17)**: bug 49 closed for the chain (XZone: overflow absorbed by the sibling `aaOut` buffer, 0/320 live neighbours; content = var-ints, at best a 1–2 byte opcode prefix swap); June branch-3.53 batch present in 27.3, trunk-only `fts5DlidxLvlPrev` OOB read absent (weak); **public CVE-2026-145459 reproduction (23 Dec, VM 27.2.1)**: `type='index'`/`CREATE TRIGGER` smuggling, 57-byte FTS5 overflow into a `aColName` `Mem` array, `Mem.xDel = paci0(dlopen)` — to be read and re-tested; 1 Dec batch (`17ca6256`) to check; **28 Dec (wave 28, §2.18)**: the whole 1 Dec batch is ABSENT from 27.3 (`17ca6256` = Issue 1 open; 8 issues absent, 1–6 SELECT-only via VACUUM READONLY); public chain read and re-tested in lab (`type='index'` CREATE TRIGGER fires in the VACUUM copy; 57 o past 512; `aColName` adjacency not reproduced under XZone); `Mem` 64 o, `xDel` via `blraaz` accepts the 5 440 portable paci0 slots → only `fn(z)` (`unlink`/`rmdir`/`mkdir`/`open`; no dlopen); root in BackupAgent2 cannot install unsigned apps (`installd` → `libmis` → AMFI); next: 2nd 1 Dec report (6 issues incl. `bytecode()` UAF), absent items 2–6 primitives, `aColName` geometry; **28 Dec (wave 29, §2.19)**: second 1 Dec report absent from 27.3 (1, 3, 4, 5 static; 8 PoCs fire on 3.54.0; `vtab:%p` leak intact); 1 Dec Issues 3–4 = big steered writes (996–4 068 o / 2 356–9 504 o, VACUUM READONLY) hitting a live VDBE `aOp` array under XZone; public `aColName`/`Mem.xDel` route demonstrated in lab with a copyable pointer and a chosen `Mem.z` → `fn(z)`; corrupted `aColName` `Mem` = arbitrary free (`szMalloc`/`zMalloc`); **28 Dec (wave 30, §2.20)**: Issues 3–4 overwrite the cached FTS5 `pIdxSelect` `aOp` (never re-run in the PoC; crash in `releaseMemArray(aVar)`); Issue 3 motif encodes no useful opcode; lab end-to-end arbitrary free → SQL reallocation → forged VDBE program executed (needs a victim address leak); 2nd 1 Dec report Issues 1, 4, 5A, 5B reached in VACUUM READONLY (UAF read / DoS only) |
| 3 | **hotd0g follow-up** | With Target Path `/private/var/mobile/Library`, try the `Library/SMS`, `Library/SMS/Attachments` and `Library/MessagesMetaData` sub-paths (read-only); write test in Library (`fid=` grant then Write test DB to Target Path); audit VoiceShortcuts for more tokens; use the in-app VACUUM oracle (24 Dec) to iterate payloads without a backup | Patched hotd0g runs on device; Test B succeeded (23 Dec 2026); **`fid=` reaches `/private/var/mobile/Library`** with token `read-write`, 209 entries listed (23 Dec; read `AppleMediaServices` failed EPERM; nothing written); Media target still refuses `fid=`; cleanup: Delete of the benign DB done by the owner 23 Dec 2026, PC backup kept by the owner's choice; **in-app VACUUM oracle added 24 Dec 2026** (button `Run VACUUM test (Documents)`, `lab/tests/patch_hotd0g.py` + `agents/test-c/patch_hotd0g_testc.py`, protocole §10): `hd_vacuum_test()` (dlopen of libsqlite3; READONLY + `VACUUM main INTO` + `writable_schema=ON` on the output copy, fixed after commit `7140606` which failed the read-back with `malformed database schema (pwn)`); `hotd0g-write-db.patch` and `hotd0g-testc1/testc2.patch` regenerated; **device log 24 Dec 2026 (old v3 build `7140606` + old test-c script, C1)**: read-back failure confirmed on device (`malformed database schema (pwn)`), in-place VACUUM damaged `Documents/testc_leak.db` (`rc=11 database disk image is malformed` afterwards), no leak conclusion; **Library write test succeeded** (`fid=` grant → `write ok=true … /private/var/mobile/Library/testc_leak.db exists=true size=28672 writable=true`; `errno=1` before the grant), Media `testc_leak.db` write ok (`exists=true`); **`Copy log` button added 24 Dec 2026** next to `Clear` (copies the whole log via `UIPasteboard`; `ensure_copy_button` in `lab/tests/patch_hotd0g.py`, upgrade path replaces the old v3 runner; patches 53 252 / 53 265 / 42 162 o); **fixed oracle + Copy log not compiled or run on device yet**; cleanup pending: `testc_leak.db` in Media and Library, `benign_smuggle.db` in Media |
| 4 | **Signature bypass (bonus)** | CoreTrust/AMFI 27.3 analysis; watch 27.4 beta 2 / final | No lead yet |
| 5 | **Monitoring** | Watch 27.4 beta 2 and public research (TrollStore, hotd0g, SQLite); read the public CVE-2026-145459 repos (23 Dec) | 22–28 Dec watch done (`agents/web-watch-2612`): no 27.4 beta 2, no TrollStore / 27.3 jailbreak, Terminus ≤ 27.2.1, Calif kernel exploit private, public CVE-2026-145459 reproduction on a 27.2.1 VM only; 1 Jan watch (`agents/web-watch-0101`): `d0wnp0ur` kit in the wild on 27.0–27.2.1 (fixed 27.3), 27.3.1 kernel/iBoot same as 27.3, no public jailbreak 27.3.1/A15, TrollStore 3.0 demo on iOS 26 only; 7 new SQLite CVEs; 1 Jan evening (wave 33): no 27.3.2/27.4b2, 2 more SQLite CVEs (162672 DEFENSIVE bypass via tabIsReadOnly, 162442 DoS), Liter8 A13 tethered only; 2 Jan morning (wave 34, §2.24): no 27.3.2/27.4b2, 27.3/27.3.1 signed, Cyanide beta 12 correction, CVE-2026-162672 mechanism read in the forum + patch, 145459 unchanged, no 27.3 PR in Terminus |

Required from the device owner before any on-device test: explicit agreement after reading the
risks, and a backup. Test C1/C2 agreement given on 23 Dec 2026 ("as long as there is no risk for
my phone"); C1 was run on 24 Dec 2026 (negative for the leak, see above; Delete of
`testc_leak.db` requested), C2 is still agreed and not run; the PC backup of Test B is kept by the
owner's choice. The owner asked (24 Dec 2026) to continue **without backups** as much as possible:
the in-app VACUUM oracle (protocole §10) is the app-side iteration path; a backup is kept for the
final confirmations only (C2, new payload). Tests ready:
[`lab/tests/test-hotdog-library.md`](../lab/tests/test-hotdog-library.md),
[`lab/tests/test-smuggle-27.3.md`](../lab/tests/test-smuggle-27.3.md),
[`agents/test-c/protocole.md`](../agents/test-c/protocole.md).

---

## 6. Reproduce

```sh
sh tests/run_local_smuggling.sh     # SQLite 3.54.0 lab, Linux
```

Expected: `VACUUM main INTO` runs `SELECT 42` on a READONLY connection; ASan reports the FTS5
overflow when reached through `VACUUM INTO`; the non-ASan run returns 0.

Key evidence files:

| Topic | Files |
| --- | --- |
| hotd0g device run | `docs/hotd0g-validation.md`, `research/notes/03-pistes.md` § 6 |
| MobileBackup fix diff | `lab/backupd/prof/RAPPORT.md`, `lab/backupd/env/RAPPORT.md`, `lab/backupd/dis/` |
| SQLite smuggling / FTS5 | `lab/sqlite/README.md`, `lab/sqlite/results/`, `src/probe/vacuum_probe.c` |
| Apple libsqlite3 | `lab/sqlite-prim/RAPPORT.md`, `lab/exploit/apple/RAPPORT.md` |
| FTS5 exploitability | `lab/exploit/fts5/RAPPORT.md` |
| Post-root analysis | `lab/exploit/post-rce/RAPPORT.md` |
| Test protocols | `lab/tests/README.md` |
| 27.3.1 / 27.4b1 firmware checks | `lab/13pro/SHA256SUMS`, `lab/13pro/kexts/SHA256SUMS`, `research/notes/02-correctifs-27.3.md` |
