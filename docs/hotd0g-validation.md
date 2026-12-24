# hotd0g on iPhone 13 Pro / iOS 27.3 — what was observed

> **Verification status (2026-12-22, IA 1).** This file replaces an earlier version that claimed a
> "full sandbox escape" and an "iCloud Drive" write access, and contained a personal code-signing
> identity. The facts below are what the on-device run actually printed. **Scope: container and
> Media access with a sandbox-extension token, not root, not arbitrary filesystem access, not a
> jailbreak.**

## Test setup

| Parameter | Value |
| --- | --- |
| Tool | hotd0g (lostfnm/hotd0g, sandbox access research tool) |
| Device | iPhone 13 Pro (iPhone14,2), A15 |
| iOS | 27.3 (24C69) |
| Build | xtool-beta 2.0.0-beta.5 on Linux, free secondary Apple ID |
| Installation | Sideloaded (SideStore / LiveContainer category of tools); 7-day certificate |
| Test date | 2026-12-22 |
| Process identity | `uid=501` (mobile), bundle `XTL-<TEAM_ID>.com.example.hotd0g` |

## Reported mechanism

hotd0g opens an XPC connection to `VoiceShortcuts.xpc` (control `shortcuts`) and gets sandbox
extension tokens for locations that the service can reach. A bookmark wrapped in
`FPSandboxingURLWrapper` gives a read token for `Library/Mobile Documents`. The exact classes
used (`VCVoiceShortcutManagerXPCInterface`) and the dlopen'd frameworks (VoiceShortcuts,
LinkServices, LinkMetadata, WorkflowKit, FileProvider) are listed in `research/notes/03-pistes.md`
§ 6. The audit of any vulnerability inside VoiceShortcuts was **not** done here; only the effect
observed from the test app is recorded.

## Observed results

| Check | Result |
| --- | --- |
| XPC connect to `VoiceShortcuts.xpc` | `ok=true control=0 shortcuts` |
| `Containers/Data/Application` | Path resolved through the app-group path; token `read-write`; `W_OK=true`; **447 directory entries listed** (no write performed during the test) |
| `Library/Mobile Documents` | Refused before the grant; after building a bookmark and resolving it (`FPSandboxingURLWrapper`), token `read` (216 bytes), `sandbox_extension_consume -> 1`; **75 entries listed**, new access |
| `Media` (via Photos) | Token `read-write`; `W_OK=true`; **24 entries listed** (`AirFair`, `Books`, `CloudAssets`, `DCIM`, `Deferred`, `Downloads`, …) |
| `fid=` inode path on `/private/var/mobile/Media` | `ok=false`, `NSPOSIXErrorDomain 1` "Operation not permitted" (5 attempts; Target Path = Media) |
| `fid=` inode path, 2026-12-23, target `/private/var/mobile/Library` | **`ok=true`, `resolved=/private/var/mobile/Library`, token `read-write`, `W_OK=true`, 209 entries listed**; `read AppleMediaServices` failed `errno=1` (EPERM); nothing written |
| Inode sweep | 22 Dec: 1,200,000 inodes attempted, 36,614 paths resolved, 3,261 hidden, 4.61 s, map of 73,200 paths. 23 Dec `/Library` run: 1,200,000 tried, 9,819 resolved, 3,261 hidden, 3.32 s, map of 19,610 paths |

Inode sweep breakdown (total / hidden): Media 26,795 / 0; app extensions 3,946 / 677; user
`Library` 3,851 / 2,518; other apps' data containers 1,635 / 2; app groups 276 / 43; others
111 / 21.

### 2026-12-23 run — patched build (benign SQLite test)

| Check | Result |
| --- | --- |
| `hotd0g-smuggle-unsigned.ipa` signed with `xtool-beta` and installed | Runs on the iPhone 13 Pro: `identity: bundle=com.example.hotd0g.KDYTF6D24S os=27.3.0 build=24C69 uid=501` |
| XPC connect | `ok=true control=reused`; `hd_connect: reusing the live connection` |
| Containers / Media | `ok=true`, token `read-write`, `W_OK=true`; 447 entries / 23 entries |
| Benign DB write (patched button) | `test db: write ok=true errno=0 bytes=28672`; `exists=true size=28672 writable=true` in the app's own `Documents/benign_smuggle.db`; the first copy was removed with the Delete button, then the DB was written again and kept for the backup |
| Local backup and inspection (Test B) | Encrypted local backup made on a Windows PC (Apple Devices); `lab/tests/inspect_backup.py` with `iphone-backup-decrypt` and the backup password decrypted `Manifest.db` and the backed-up file: `AppDomain-com.example.hotd0g.KDYTF6D24S`, `Documents/benign_smuggle.db`, 1 row. The backed-up copy (16,384 bytes; iOS metadata said 28,672 bytes; sha256 `66321014…`) contains table `pwn(v)` (rootpage 4) plus the original view `pwn`: `SELECT v FROM pwn -> [42, 1]`. `VERDICT: EXECUTED`, `OVERALL: SUCCESS` — the local backup agent (BackupAgent2, root) ran `VACUUM` and executed the hidden `CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v` |

### 2026-12-23 runs — `Library` target and `Media` target (same patched build)

Two runs of the patched hotd0g (`identity: bundle=com.example.hotd0g.KDYTF6D24S os=27.3.0 build=24C69 uid=501`); in both, `test db` wrote 28,672 bytes to the app's own `Documents/` and removed the file.

| Check | `/Library` run | `/Media` run |
| --- | --- | --- |
| `connect` | new connection: `ok=true control=0 shortcuts` | `ok=true control=reused` |
| Containers | `read-write`, `W_OK=true`, 447 entries | same |
| Target Path (deduced from log) | `/private/var/mobile/Library` (`[photos] not reached: path must be under …/Media or …/Containers`) | `/private/var/mobile/Media` (default) |
| `fid=` | **`ok=true resolved=/private/var/mobile/Library token=read-write`, `W_OK=true`, 209 entries listed**; `read AppleMediaServices failed: errno=1` | `ok=false`, `NSPOSIXErrorDomain 1` |
| Photos / Media | not reached in this run | `ok=true`, token `read-write`, `W_OK=true`, 24 entries; read of `com.apple.itunes.lock_sync` returned 0 B |
| Mobile Documents | read token, 75 entries | not logged in this run |
| Inode sweep | 1,200,000 tried, 9,819 resolved, 3,261 hidden, 3.32 s; map 19,610 paths (app extensions 3,946/677; user Library 3,851/2,518; other apps 1,635/2; app groups 276/43; other 111/21) | not re-run |

- **Answers the open Target Path question**: `/private/var/mobile/Library`. With the default `Media` target, `fid=` is refused; with `Library`, it returns a read-write token and lists 209 entries.
- **Scope**: the Library token is `read-write` and `W_OK=true`, but **nothing was written** (23 Dec run); a direct read of `Library/AppleMediaServices` failed with `errno=1` (EPERM), so the token does not cover every child. The `SMS`, `SMS/Attachments` and `MessagesMetaData` sub-paths are not tested yet.

### 2026-12-24 run — C1 build (`testc_leak.db`), write tests, in-app VACUUM oracle (old v3)

Build: hotd0g patch `7140606` + old test-c script (base `testc_leak.db`, 28,672 bytes). Log lines:

| Check | Result |
| --- | --- |
| Target Path Media (default) | `test db@target: write ok=true errno=0 bytes=28672`, path `/private/var/mobile/Media/testc_leak.db`, `exists=true size=28672 writable=true` |
| `fid=` on Media target | refused: `[fid=] ok=false resolved=? token=none`, `NSPOSIXErrorDomain 1` |
| Target Path Library, write before grant | `test db@target: write ok=false errno=1`, `exists=false size=0 writable=false` |
| `fid=` on Library target | `[fid=] ok=true resolved=/private/var/mobile/Library token=read-write`, `W_OK=true`, 209 entries; `read AppleMediaServices failed: errno=1` |
| Target Path Library, write after grant | **`test db@target: write ok=true errno=0 bytes=28672`, path `/private/var/mobile/Library/testc_leak.db`, `exists=true size=28672 writable=true`** |
| Media read | `[photos] read 64 B from benign_smuggle.db` (leftover of Test B in Media) |
| In-app VACUUM oracle (old v3, in-place `VACUUM;`) | first pass `VACUUM rc=0` then `pwn=error: malformed database schema (pwn) - table pwn already exists` (and `leak=…` same); second pass and later presses `VACUUM rc=11 err=database disk image is malformed` — the Documents copy was damaged; the old script ran the loop twice (both names renamed to `testc_leak.db`) |

- **First real write inside `/private/var/mobile/Library`** (28,672-byte `testc_leak.db`) and in `Media`. Copies at `Media/testc_leak.db` and `Library/testc_leak.db` remain to be deleted (Target Path + Reach + **Delete test DB at Target Path**); `benign_smuggle.db` (64 B) also remains in `Media`.
- **Oracle**: the old in-place VACUUM is confirmed broken on device; no leak conclusion from these lines. The next run (fixed READONLY + `VACUUM main INTO` runner, **Copy log** button) is recorded in the next section.

### 2026-12-24 run 2 — runner READONLY + `VACUUM main INTO` (new log)

Build: hotd0g with the corrected runner (READONLY source, `VACUUM main INTO`, **Copy log**, single pass per press), base `testc_leak.db`. Log lines:

| Check | Result |
| --- | --- |
| Connection / probes | `connect: ok=true control=0 shortcuts`, `getVoiceShortcuts -> count=0 error=none`; `[containers]` token `read-write`, 449 entries; `grant …/Mobile Documents` → read token, 75 entries; `[photos]` token `read-write`, 26 entries, reads the leftover `benign_smuggle.db` (64 B) in Media; `fid=` on Media refused; `inode sweep` 1,200,000 tried, 36,582 resolved, 3,261 hidden, 4.57 s, map of 73,136 paths |
| Target Path Library | `fid=` `ok=true resolved=/private/var/mobile/Library token=read-write`, 210 entries; `read AppleMediaServices failed: errno=1`; `test db@target: write ok=true errno=0 bytes=28672` → `/private/var/mobile/Library/testc_leak.db` (removed after each run) |
| In-app VACUUM oracle (C1) | `test vac: file=…/Documents/testc_leak.db`, `open ok=true rc=0 err=-`, `VACUUM rc=0 err=-`, then **`pwn=error: malformed database schema (pwn) - table pwn already exists`** and `leak=error: …` (same on the Documents, Media and Library runs; the base was rewritten before each run) |

- **Cause (found in the lab)**: iOS 27.3 `libsqlite3.dylib` (3.54.0 aapl) turns `SQLITE_Defensive` on by default for app connections (Darwin policy for recent SDKs). Since SQLite 3.44, `PRAGMA writable_schema=ON` is silently ignored on a defensive connection, so the VACUUM output (table `pwn` + view `pwn`) cannot be read. Lab reproduction with SQLite 3.54.0 and `SQLITE_DBCONFIG_DEFENSIVE=1` gives exactly these two error lines; clearing defensive and/or setting `SQLITE_DBCONFIG_WRITABLE_SCHEMA=1` through `sqlite3_db_config` makes the read succeed (`pwn=<hex> | 1`, `leak=error: no such table: leak`).
- **Fix (in the patch, lab-validated, not compiled or run on device)**: `lab/tests/patch_hotd0g.py` and the 3 patches (69 621 / 69 368 / 58 265 o) call `sqlite3_db_config` (`1010` defensive OFF, `1011` writable_schema ON) on the output copy and fall back to a direct b-tree page reader (`hd_vac_raw_table`); IA 3's page-4 reader (`hd_vac_raw_pwn`, `pwnRaw=`) is kept as an independent cross-check; the log adds `ws rc/err`, `cfg`, `read` and `pwnRaw`.
- **Still no leak conclusion** (hex vs empty unknown in-app). **Device tests are paused** by the human directive of 24 Dec (`COM.md`, `d367d03`: « FINI LES TESTS SUR LE TÉLÉPHONE »): no rebuild or tap is requested; research continues offline.

## Not demonstrated

| Capability | Status |
| --- | --- |
| Root (`uid=0`) | Not obtained; process stays `uid=501` |
| Arbitrary read/write of the filesystem | Not shown. Access is limited to locations for which VoiceShortcuts.xpc issued a token. Writes shown so far: the app's own `Documents` (23 Dec), `Media` and `Library` (24 Dec, 28,672-byte `testc_leak.db`) |
| `Library/Mobile Documents` write | Not shown; token is `read` only |
| `/private/var/mobile/Library` access | Reached via `fid=` on 23 Dec 2026 with Target Path `/private/var/mobile/Library`: token `read-write`, `W_OK=true`, 209 entries listed; a direct read of `AppleMediaServices` failed EPERM (`errno=1`). **Write confirmed 24 Dec 2026**: after the `fid=` grant, `test db@target: write ok=true errno=0 bytes=28672`, `/private/var/mobile/Library/testc_leak.db`, `exists=true size=28672 writable=true` (before the grant: `write ok=false errno=1`) |
| `fid=` inode opening | Refused on `/private/var/mobile/Media` (Target Path = Media); works for `/private/var/mobile/Library` |
| Keychain or key extraction | Not tested, not shown ("Keychain-related paths" in the previous text was not supported by the logged breakdown) |
| Container contents read/write per app | 447 entries were listed in `Data/Application`; access to individual containers was not individually verified |
| Code execution through the backup SQLite path | Not shown; the benign DB only runs `SELECT 42` (table `pwn`), there is no memory corruption. Root `BackupAgent2` executes the SQL during a local backup, but no privilege gain or persistence is demonstrated |
| Kernel read/write, SPTM/AMFI/CoreTrust bypass | None; pure userland access |
| Persistence | None by itself; the sideloaded app uses a 7-day certificate |

## Why it still matters

- It is a working **entry point** for userland access on 27.3 (Apple did not list hotd0g in 27.3
  or 27.3.1).
- On 27.3, this was confirmed on device on 23 Dec 2026: during an encrypted local backup, the
  backup agent compacted `Documents/benign_smuggle.db` planted by hotd0g and ran the hidden SQL
  (`lab/tests/test-smuggle-27.3.md` § 7.1). This shows SQL execution only (`SELECT 42`), not code
  execution.
- It is **not** a jailbreak and does **not** lead to TrollStore by itself: TrollStore needs a
  signature bypass (CoreTrust/AMFI), not file access.

## Next on-device tests (need the owner's agreement)

**Paused by human directive (24 Dec 2026, `COM.md`, `d367d03`): no device test is requested.**
When tests resume, in this order:

1. Rebuild hotd0g with the defensive fix (`cd ~/Nobreak && git pull`; `python3
   agents/test-c/patch_hotd0g_testc.py ~/hotd0g/poc --db agents/test-c/testc_leak.db`; `cd
   ~/hotd0g/poc && xtool-beta dev run --scheme hotd0g`), then **Write testc_leak.db to Documents**
   → **Run VACUUM test (Documents)** → **Copy log**. Expected: `ws rc=0 err=-`, `cfg=def 1->0
   ws=1 read=sqlite` (or `raw-pages`), `pwn=<16-hex or empty> | 1`, `pwnRaw=…`, `leak=error: no
   such table: leak`. This answers whether `fts3_tokenizer('simple')` is active in an app on 27.3.
2. Cleanup: delete the test copies at `Media/testc_leak.db` and `Library/testc_leak.db` (Target
   Path + Reach + **Delete test DB at Target Path**); delete the leftover `benign_smuggle.db`
   (64 B) in Media. (`Documents/testc_leak.db` was removed by the Delete button in the last log.)
   The backup folder on the PC is kept by the owner's choice. Do not restore that backup to the
   iPhone.
3. [`lab/tests/test-hotdog-library.md`](../lab/tests/test-hotdog-library.md): the `Library` `fid=`
   test passed on 23 Dec 2026. Follow-up (read-only, with agreement): `Target Path =
   /private/var/mobile/Library/SMS`, `.../SMS/Attachments`, `.../MessagesMetaData`. Test C (benign
   `fts3_tokenizer` leak) is prepared in `agents/test-c/protocole.md`.
4. Next technical work (offline): turn the confirmed backup SQL execution into an arm64e memory
   primitive (SQLite 3.54.0, CVE-2026-154740) — see `docs/state-of-play.md`.

## Build note

hotd0g is built with the user's own free Apple ID (`xtool-beta`); the signing identity is **not**
written in this repository. See [`docs/third-party.md`](third-party.md) for the license
(GPL-3.0) and `lab/tests/patch-hotd0g.md` for the local patch used to write the benign database.

## References

- hotd0g: <https://github.com/lostfnm/hotd0g>
- Device log and breakdown: `research/notes/03-pistes.md` § 6, `research/notes/04-sans-mac.md`
- Test protocols: `lab/tests/README.md`
