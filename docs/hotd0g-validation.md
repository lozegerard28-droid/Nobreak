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
| `fid=` inode path on `/private/var/mobile/Media` | `ok=false`, `NSPOSIXErrorDomain 1` "Operation not permitted" (5 attempts) |
| `fid=` inode path, 2026-12-23 run | Same refusal (`ok=false`, `NSPOSIXErrorDomain 1`); the Target Path value was not logged and must be confirmed (Library or default Media) |
| Inode sweep | 1,200,000 inodes attempted, 36,614 paths resolved, 3,261 hidden, 4.61 s, map of 73,200 paths |

Inode sweep breakdown (total / hidden): Media 26,795 / 0; app extensions 3,946 / 677; user
`Library` 3,851 / 2,518; other apps' data containers 1,635 / 2; app groups 276 / 43; others
111 / 21.

### 2026-12-23 run — patched build (benign SQLite test)

| Check | Result |
| --- | --- |
| `hotd0g-smuggle-unsigned.ipa` signed with `xtool-beta` and installed | Runs on the iPhone 13 Pro: `identity: bundle=com.example.hotd0g.KDYTF6D24S os=27.3.0 build=24C69 uid=501` |
| XPC connect | `ok=true control=reused`; `hd_connect: reusing the live connection` |
| Containers / Media | `ok=true`, token `read-write`, `W_OK=true`; 447 entries / 23 entries |
| Benign DB write (patched button) | `test db: write ok=true errno=0 bytes=28672`; `exists=true size=28672 writable=true` in the app's own `Documents/benign_smuggle.db`; the file was then removed with the Delete button. The local-backup test (steps 3–4) is still to do |

## Not demonstrated

| Capability | Status |
| --- | --- |
| Root (`uid=0`) | Not obtained; process stays `uid=501` |
| Arbitrary read/write of the filesystem | Not shown. Access is limited to locations for which VoiceShortcuts.xpc issued a token |
| `Library/Mobile Documents` write | Not shown; token is `read` only |
| `/private/var/mobile/Library` access | Not reached; `fid=` returned `NSPOSIXErrorDomain 1` on 2026-12-23 (Target Path value to confirm) |
| `fid=` inode opening | Refused on `/private/var/mobile/Media` |
| Keychain or key extraction | Not tested, not shown ("Keychain-related paths" in the previous text was not supported by the logged breakdown) |
| Container contents read/write per app | 447 entries were listed in `Data/Application`; access to individual containers was not individually verified |
| Kernel read/write, SPTM/AMFI/CoreTrust bypass | None; pure userland access |
| Persistence | None by itself; the sideloaded app uses a 7-day certificate |

## Why it still matters

- It is a working **entry point** for userland access on 27.3 (Apple did not list hotd0g in 27.3
  or 27.3.1).
- On 27.3, `backupd` processes SQLite databases found in app containers. A test app that can
  write into its own container can therefore plant a database for the MobileBackup track
  (`lab/tests/test-smuggle-27.3.md`).
- It is **not** a jailbreak and does **not** lead to TrollStore by itself: TrollStore needs a
  signature bypass (CoreTrust/AMFI), not file access.

## Next on-device tests (need the owner's agreement)

1. [`lab/tests/test-hotdog-library.md`](../lab/tests/test-hotdog-library.md): read-only `fid=`
   check with `Target Path = /private/var/mobile/Library` (confirm the Target Path value; no
   write in `Library`).
2. [`lab/tests/test-smuggle-27.3.md`](../lab/tests/test-smuggle-27.3.md): benign SQL smuggling
   check through a local backup; the database only runs `SELECT 42`, there is no payload.
   Step 2 (DB write) is done; write the DB again (it was deleted), make an unencrypted local
   backup, then run `inspect_backup.py`.

## Build note

hotd0g is built with the user's own free Apple ID (`xtool-beta`); the signing identity is **not**
written in this repository. See [`docs/third-party.md`](third-party.md) for the license
(GPL-3.0) and `lab/tests/patch-hotd0g.md` for the local patch used to write the benign database.

## References

- hotd0g: <https://github.com/lostfnm/hotd0g>
- Device log and breakdown: `research/notes/03-pistes.md` § 6, `research/notes/04-sans-mac.md`
- Test protocols: `lab/tests/README.md`
