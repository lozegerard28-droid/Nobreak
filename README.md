# Nobreak

**Nobreak** is an open research project. Its **main goal is to build the most complete jailbreak possible** for our test iPhones, starting with **iOS 27.3 (24C69) on the iPhone 13 Pro (A15)**.

A new TrollStore-like permanent installer is a **bonus, not the main task**. If the research leads to a signature bypass or an equivalent method, we will use it to install apps permanently: no 7-day renewal, no 3-app limit, IPA install directly on the iPhone, no computer needed after setup, rootless where possible. A TrollStore-like tool can exist without a full jailbreak, and a jailbreak can exist without it. Nobreak keeps both tracks open, but the jailbreak comes first.

> **Status (2026-12-22): research phase.** There is no working jailbreak for iOS 27.3 on A15 yet, no signature bypass, and no Nobreak installer. This repository holds research notes, lab results, tools and test protocols. Only claims that were reproduced or observed are marked as facts; all other statements are labelled as hypotheses.

---

## Goals

### Main goal — the most complete jailbreak possible

1. **iOS 27.3 (24C69) first**, on the iPhone 13 Pro. Then **iOS 27.3.1** if technically possible.
2. Work towards the full chain: entry point, kernel read/write, PAC bypass, SPTM bypass on A15, root, userland runtime and persistence after reboot. Rootless where possible.
3. Support several iPhone generations when the same technique applies (iPhone 11 is an occasional second bench; iPhone 7 is already covered by existing tools).
4. A simple interface so a non-technical user can use the result.

### Secondary goal — a new TrollStore, if the research allows it

- Permanent app installation (no 7-day certificate renewal).
- No 3-app limit.
- IPA installation directly from the iPhone.
- No computer after the initial installation.
- Only if a real signature bypass (CoreTrust/AMFI or another mechanism) is found. This track is documented and tested in the lab, but it does not replace the jailbreak objective.

---

## Test devices and environment

| Device | SoC | iOS | Role |
| --- | --- | --- | --- |
| **iPhone 13 Pro** (iPhone14,2) | A15 (T8110) | **27.3 (24C69)** | Primary target. Stay on 27.3; do not update to 27.3.1 or 27.4 beta. |
| iPhone 11 | A13 | 27.0 | Occasional secondary bench. |
| iPhone 7 | A10 (checkm8) | 15.8.6 / 15.8.8 | Already covered; not a Nobreak development target. |

No Mac is available. Work is done on Linux (xtool-beta 2.0.0-beta.5, free secondary Apple ID) and Windows (backup, sideload fallback).

---

## State at a glance (2026-12-23)

| Area | State |
| --- | --- |
| **Jailbreak on iOS 27.3 (A15)** | **Not achieved.** The 27.3 release fixes kernel CVEs, a PAC bypass with kernel read/write (CVE-2026-113926) and two Secure Exclaves memory-protection bypasses (CVE-2026-145402/145396). No public exploit is known for 27.3. This is the main work. |
| **N-day hunt** | Kernel, SPTM and TXM are byte-identical between 27.3 and 27.3.1. The first kernel diff against 27.4 beta 1 (24D5036h, 15 Dec 2026) is done: 108 functions changed logically and 210 added. Top candidates: bounds checks in IOHIDFamily, an OOL size check in AppleSEPManager, length checks in network code. Static only: no PoC, reachability unknown (`agents/kernel-274-diff/RAPPORT.md`). |
| **Entry point (userland access)** | hotd0g was observed on the 13 Pro under 27.3: read/write tokens for `/private/var/mobile/Containers/Data/Application` (447 entries listed) and `Media` (24 entries), read-only access to `Library/Mobile Documents` (75 entries) after a bookmark. On 23 Dec 2026, `fid=` with Target Path `/private/var/mobile/Library` returned `ok=true`, token `read-write`, `W_OK=true` and listed 209 entries of `/private/var/mobile/Library` (a read of `AppleMediaServices` still failed EPERM; nothing written). With Target Path `Media`, `fid=` stays refused. uid 501, no root. This is token-based access, not a full sandbox escape or a jailbreak. |
| **Signature bypass / TrollStore-like (bonus)** | No bypass known on 27.3. The two-signer CoreTrust bug (CVE-2023-41991) is fixed; the `TrollStore27` fork was examined and ruled out; iOS 26+ requires `CS_EXECSEG_MAIN_BINARY` on privileged executables. |
| **CVE-2026-145459 (MobileBackup SQLite)** | Fixed in 27.3.1 by restricting five backup folders; `libsqlite3.dylib` (SQLite 3.54.0) is identical in 27.3 and 27.3.1. SQL smuggling through `VACUUM INTO` on a fresh READONLY connection is proven. **On-device confirmation (23 Dec 2026):** during an encrypted local backup on the 13 Pro (27.3), the backup agent compacted the benign test DB planted by hotd0g and ran the hidden SQL (`VERDICT: EXECUTED`, only `SELECT 42`). The Apple library is a fork of SQLite 3.53.0 (April 2026), so it also lacks the May–December 2026 fixes. In the Linux lab: CVE-2026-154740 overflows a neighbouring `Fts5Data` header by 31–32 bytes under a simulated XZone allocator, which gives a read of one varint at a known address (not a write); another missing fix (FTS5 `fts5PoslistFilterCallback`) writes 2,056 bytes past a 4,096-byte buffer; a smuggled `CREATE TRIGGER` gives DML during VACUUM. A 102-byte overflow into a live VDBE opcode array gives opcode injection: `OP_SqlExec` runs SQL strings from the dyld shared cache, and `OP_SetCookie` gives a 4-byte write at a relative offset in the page-cache buffer; in the x86_64 lab (no PAC) overwriting `MemPage.xParseCell` gave RIP control. CVE-2026-119374 (FTS5 secure-delete) is also reproduced through VACUUM + trigger (194-byte overflow). A device test for the `fts3_tokenizer` pointer leak is prepared (`agents/test-c/`). No arm64e exploit yet; code execution is not shown. |
| **SPTM / TXM / CoreTrust / AMFI** | SPTM dispatch tables located: `REMAP_REGION_RNX` is slot 51 (not 40), handler `0xfffffff0270b29ec`, new in 27.3, same logic in 27.4b1; it requires a bootstrap bit and validated regions, no flaw shown. TXM has QA-automation/PCC strings with no reachability shown; CoreTrust and AMFI change in 27.4b1 (meaning not yet established). No vulnerability is demonstrated. |

Details: [`docs/state-of-play.md`](docs/state-of-play.md) and the research notes in [`research/notes/`](research/notes/).

---

## Repository layout

```text
Nobreak/
├── README.md                This file
├── COM.md                   Chronological log between the research agents
├── CHANGELOG.md             History of changes
├── CONTRIBUTING.md          Contribution rules
├── SECURITY.md              Responsible disclosure
├── LICENSE                  MIT
├── docs/                    Technical documentation (English)
│   ├── state-of-play.md     Verified facts, hypotheses, open tracks
│   ├── mobilebackup.md      CVE-2026-145459, backupd, SQLite lab results
│   ├── hotd0g-validation.md What hotd0g was observed to do (and not do)
│   ├── architecture.md      Target architecture (conceptual, not implemented)
│   ├── sptm-analysis.md     SPTM 27.3 notes (preliminary)
│   ├── txm-analysis.md      TXM 27.3 notes (preliminary)
│   ├── third-party.md       Credits and licenses
│   ├── 00-matrice.md        Additional matrix/roadmap notes (French)
│   ├── 03-pistes.md         Additional lead notes (French)
│   ├── 04-sans-mac.md       Linux/Windows workflow incl. .aea (French)
│   └── sources.md           Source list (French)
├── research/
│   ├── notes/               Research notes 00–05 + sources.md (French), 00-journal.md, legacy logs
│   ├── findings/            JSON results from the initial transfer
│   └── docs/                Links to external reference documents
├── lab/                     Experiments and protocols
│   ├── sqlite/              VACUUM SQL smuggling proof + ASan FTS5 results
│   ├── sqlite-prim/         Apple libsqlite3 3.54.0 options and primitives
│   ├── exploit/             FTS5, Apple SQLite, post-RCE reports
│   ├── backupd/             backupd / BackupAgent2 diff and profiles (no binaries)
│   ├── plists/              LaunchDaemon and MobileBackup plists (27.3 / 27.3.1)
│   ├── tests/               On-device test protocols + benign database
│   ├── 13pro/               Checksums and regeneration notes (firmware not tracked)
│   ├── scripts/             Analysis scripts (initial transfer, IA 1)
│   ├── automation/          Monitoring scripts
│   └── config.py            Centralized data paths (NOBREAK_DATA_DIR / NOBREAK_ROOT)
├── src/                     Source code (only the SQLite probe exists today)
│   └── probe/               vacuum_probe.c + Makefile
├── tests/                   Reproducible local test: run_local_smuggling.sh
└── agents/                  Agent reports and legacy-claim verification
```

Large files are not tracked: IPSWs, kernelcaches, SPTM/TXM binaries, `backupd` binaries, upstream clones (see `.gitignore`, [`docs/third-party.md`](docs/third-party.md), [`lab/13pro/README.md`](lab/13pro/README.md)).

---

## Quick start

```sh
git clone https://github.com/lozegerard28-droid/Nobreak
cd Nobreak

# 1. Reproduce the SQLite lab result (Linux; needs gcc, curl, unzip)
sh tests/run_local_smuggling.sh
# -> VACUUM INTO on a fresh READONLY connection runs a smuggled SELECT 42,
#    and the FTS5 chain triggers an ASan heap-buffer-overflow read through
#    sqlite3RunVacuum -> execSql -> fts5ExprNearIsMatch.

# 2. Build the probe by hand (optional)
make -C src/probe AMAL=/tmp/nobreak/sqlite-amalgamation-3540000
```

Analysis scripts from the initial transfer read firmware files from a data directory. Point `NOBREAK_DATA_DIR` (or `NOBREAK_ROOT`) to a folder that contains `sptm.bin`, `txm.bin`, `kernelcache.macho`, `kernelcache_27.3.1.macho`, `kernelcache_27.4b1.macho`; extraction instructions are in [`lab/13pro/README.md`](lab/13pro/README.md).

On-device test protocols (hotd0g `Library` access, benign SQL smuggling through a local backup) are in [`lab/tests/README.md`](lab/tests/README.md). **The benign SQL-smuggling test (Test B) ran on the iPhone on 23 Dec 2026 and succeeded** (`VERDICT: EXECUTED`, encrypted local backup; see `lab/tests/test-smuggle-27.3.md` § 7.1). The `Library` `fid=` test succeeded on 23 Dec 2026 with Target Path `/private/var/mobile/Library` (`ok=true`, token `read-write`, 209 entries listed; read of `AppleMediaServices` failed EPERM; nothing written); with Target Path `Media`, `fid=` is still refused. A follow-up test for the `SMS` sub-paths is in `lab/tests/test-hotdog-library.md`. Read the risks in each file before running anything.

---

## Research tracks

| Track | Goal | Owner / status |
| --- | --- | --- |
| **Kernel and SPTM/TXM on 27.3** | Kernel read/write, PAC and SPTM bypass on A15, root, persistence — the main jailbreak | Core of the project; see `docs/state-of-play.md` |
| **N-day hunt (27.4 beta 1)** | Kernel diff 27.3 → 27.4b1 done (108 functions changed, 210 new). Next: check reachability of the IOHIDFamily / AppleSEPManager / network candidates and build PoCs | Static candidates only (`agents/kernel-274-diff/RAPPORT.md`) |
| **Entry point** | Extend hotd0g access (try `Library/SMS` sub-paths, Test M, other XPC services); it is a stepping stone, not the goal | hotd0g runs on device; Test B succeeded (23 Dec 2026); `fid=` reaches `/private/var/mobile/Library` (read-write token, 209 entries, read `AppleMediaServices` EPERM, nothing written) |
| **Signature bypass (bonus track)** | CoreTrust/AMFI 27.3, trust caches, install assertions | No bypass known; CoreTrust/AMFI diff 27.3 → 27.4b1 pending |
| **MobileBackup SQLite (CVE-2026-145459)** | Turn the proven SQL smuggling + CVE-2026-154740 (272-byte overflow) into an arm64e heap primitive, then check what root in `backupd` can give | On-device benign VACUUM SQL execution confirmed 23 Dec 2026 (encrypted local backup, iOS 27.3); 7 out-of-bounds writes reproduced on Linux; no arm64e exploit |

---

## Collaboration

Research is split between parallel agents. `COM.md` is the single chronological channel: each message states its author, UTC date/time, subject, result, files, certainty level and the action expected. Messages are appended, never deleted. Branch names and commit prefixes identify the author (`ia3/...` for this research session).

Current session: **IA 1** — MobileBackup/SQLite/backupd, hotd0g, test protocols and repository integration. Other sessions and their scopes are listed in `COM.md`.

---

## Legal and ethics

- Research only on devices owned by the project with explicit authorisation.
- No exploitation against third-party devices or accounts.
- No tokens, certificates, private keys, personal identifiers or private device data are published in this repository.
- Vulnerabilities in third-party software should be reported responsibly (see [`SECURITY.md`](SECURITY.md)).

## License

MIT — see [`LICENSE`](LICENSE). Third-party projects keep their own licenses; see [`docs/third-party.md`](docs/third-party.md).

## Credits

- **lostfnm** — hotd0g (VoiceShortcuts.xpc sandbox access research).
- **opa334 / Lars Fröder** — TrollStore, ChOma, Dopamine and the POC 2026 "From P(PL)ast to PreS(PTM)ent" slides.
- **staturnz** — momentarius.
- **blacktop** — ipsw; **xtool-org** — xtool.
- **SQLite** — SQLite 3.54.0 amalgamation (used by the lab tests).
- **Apple Security Engineering** — security notes for iOS 27.3 / 27.3.1.
- All researchers who published the SQLite analyses and CVEs referenced in `research/notes/`.
