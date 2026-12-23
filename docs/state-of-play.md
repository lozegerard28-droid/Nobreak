# Nobreak — State of Play (2026-12-23)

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

### 2.1 On-device observation (2026-12-22, 13 Pro, 27.3 24C69)

hotd0g (lostfnm) obtains userland access through `VoiceShortcuts.xpc`:

- `uid=501` (mobile), no root.
- `/private/var/mobile/Containers/Data/Application`: `read-write` token, `W_OK=true`, **447 entries
  listed** (nothing written during the test).
- `/private/var/mobile/Media`: `read-write` token, **24 entries listed**.
- `/private/var/mobile/Library/Mobile Documents`: **read** token after a bookmark
  (`FPSandboxingURLWrapper`), **75 entries listed**.
- `fid=` inode access on `/private/var/mobile/Media`: refused (`NSPOSIXErrorDomain 1`).
- **`fid=` with explicit Target Path `/private/var/mobile/Library` (2026-12-23): `ok=true`,
  token `read-write` (`sandbox_extension_consume` → 3, `W_OK=true`), 209 entries listed**
  (Accessibility, Accounts, AddressBook, …); one child read denied (`AppleMediaServices`,
  errno=1) — listing is not universal read. Asymmetry: `fid=` works for Library, fails for
  Media; the `photos` route is the opposite (Media RW, refuses non-Media paths).
  Nothing written yet — capability only.
- Inode sweep: 1,200,000 attempted (9,819 resolved / 3,261 hidden in the 23/12 explicit run;
  earlier run 36,614 resolved); inode map 19,610 paths.
- Not shown: root, actual writes outside the app's own container (only capability proven),
  Keychain access, kernel or signature bypass, persistence. Apple did not list hotd0g in
  27.3 or 27.3.1.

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

### 2.4 SQLite 3.54.0 lab results (Linux)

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
  default: 1 argument leaks a `libsqlite3` pointer, 2 arguments register an arbitrary pointer
  (local SIGSEGV with `0x4141…`), but `xCreate` is called via `blraaz` (PAC key IA), so a forged
  pointer is rejected; only reuse of signed pointers (JOP) is conceivable.
- **Other SQLite CVEs checked**: CVE-2026-152923 (FTS5 UAF read, credit Qi Qin / depthfirst)
  reproduced under ASan; CVE-2026-156329 (VACUUM recursion) not reachable through a fresh
  connection; CVE-2026-156335 not present (`ENABLE_HIDDEN_COLUMNS` not compiled in).
- Reference (analogy, not proof of the in-the-wild exploit): Check Point 2019, "SELECT
  code_execution FROM * USING SQLite" (Omer Gull) — Query Hijacking + QOP with `fts3_tokenizer`.
  Apple never said CVE-2026-145459 used this technique.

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

---

## 3. Hypotheses and unverified leads

| Lead | Why it is plausible | What is missing |
| --- | --- | --- |
| CVE-2026-145459 is a backupd SQLite smuggling/RCE chain | Apple's wording (malicious SQLite DB, folder restriction) matches the backupd compaction path; the lab proves SQL execution from a crafted DB on READONLY compaction; on-device SQL execution confirmed 23 Dec 2026 (benign `SELECT 42` through an encrypted local backup) | An arm64e exploitation primitive (heap grooming, ASLR/PAC) and code execution; no proof that CVE-2026-145459 used this technique |
| CVE-2026-154740 and the six other SQLite bugs can be exploited in backupd | Seven out-of-bounds writes reproduced through the exact READONLY VACUUM + smuggled SELECT path; 272-byte `memcpy` overflow | Apple libsqlite3 is 3.54.0 (same bug); needs arm64e heap grooming, address leak / PAC work and a backup trigger |
| Kernel fixes in 27.4b1 apply to 27.3 | Preliminary static diff gives concrete candidates (IOHIDFamily, AppleSEPManager, network stack) | Reachability from an app/sandbox and PoC not shown |
| CoreTrust/AMFI changes in 27.4b1 are security fixes | CoreTrust grew in previous security releases | Identify the changed logic; check whether 27.3 is affected |
| TXM QA-automation/PCC strings are reachable from userland | The strings exist and look like developer-mode gates | No code path analysed; probably boot/device-tree gated |
| hotd0g can be extended to `Library` | The sandbox extensions come from VoiceShortcuts; `Library` paths appear in the inode map | On-device `fid=` test; XPC service audit |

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
- **FTS5 overflow as a direct reliable RCE**: limited to malloc slack on iOS; keep as a building
  block if a stronger corruption is found.
- **`TrollStore27`-style "installer already signed with the bug"**: circular.

---

## 5. Tracks and next steps

| # | Track | Next concrete step | Status |
| --- | --- | --- | --- |
| 1 | **Kernel / SPTM / PAC / userland (main goal)** | Check reachability of the IOHIDFamily / AppleSEPManager / network candidates and build PoCs; analyse the shared SPTM routine `0xfffffff0270d4138` and its callers; CoreTrust/AMFI 27.3 ↔ 27.4b1 diff | Kernel diff and SPTM tables located (static); no PoC, no exploit |
| 2 | **CVE-2026-145459 chain** | Turn CVE-2026-154740 (272-byte overflow) into an arm64e heap primitive (libmalloc layout, neighbouring object, address leak); then post-root | 7 out-of-bounds writes reproduced in the Linux lab; benign on-device test succeeded 23 Dec 2026 (encrypted local backup: `VERDICT: EXECUTED`); no arm64e exploit |
| 3 | **hotd0g follow-up** | On-device `Library` `fid=` test (read-only); audit VoiceShortcuts for more tokens | Patched hotd0g runs on device; benign DB written to `Documents` (28 672 o) and Test B succeeded (23 Dec 2026, see track 2); `fid=` on Library refused (`NSPOSIXErrorDomain 1`, Target Path value to confirm); cleanup pending |
| 4 | **Signature bypass (bonus)** | CoreTrust/AMFI 27.3 analysis; watch 27.4 beta 2 / final | No lead yet |
| 5 | **Monitoring** | Watch 27.4 beta 2 and public research (TrollStore, hotd0g, SQLite) | Pending |

Required from the device owner before any on-device test: explicit agreement after reading the
risks, and a backup. Tests ready: [`lab/tests/test-hotdog-library.md`](../lab/tests/test-hotdog-library.md),
[`lab/tests/test-smuggle-27.3.md`](../lab/tests/test-smuggle-27.3.md).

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
