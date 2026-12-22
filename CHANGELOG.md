# Changelog — Nobreak

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] — 2026-12-22

### Added
- Initial repository structure (docs/, research/, lab/, src/, tests/, agents/)
- Research transfer from Jailbreak_13Pro project:
  - SPTM analysis (sptm.bin, 1.2 MB Mach-O arm64e)
  - TXM analysis (txm.bin, 557 KB Mach-O arm64e)
  - Kernel diff 27.3 vs 27.3.1 (identical code, 934 bytes metadata only)
  - hotd0g validation results on iPhone 13 Pro / iOS 27.3
  - Automation scripts for monitoring iOS releases
- Analysis scripts for binary reverse engineering
- Communication log (COM.md) for multi-IA coordination

### Research Findings
- **hotd0g**: Full sandbox escape validated on iPhone 13 Pro (A15) / iOS 27.3 (24C69)
  - Read/write access to 447 app containers, Media, iCloud Drive
  - 36,614 paths resolved via inode sweep
  - Limitation: fid= inode-based access blocked
- **SPTM**: REMAP_REGION_RNX function identified at index 40
  - Critical target for A15 SPTM bypass (page table remapping)
  - PAC integration: auth_ptr, ptrauth_user_key validation, AUTH_USER_POINTER function
  - UAT endpoints for table/page mapping operations
- **TXM**: QA automation code paths discovered
  - "developer mode enabled due to QA automation"
  - "developer mode enabled due to PCC research build"
  - AMFI integration strings present
- **Kernel 27.3.1**: NO kernel/SPTM/TXM code changes vs 27.3
  - All CVE-2026-132409, 145402, 145396 still open on 27.3
  - Only boringssl, MobileBackup, WebKit fixed
- **iOS 27.3.1 (24C101)**: Released 21 Dec 2026, signed
- **iOS 27.4 beta**: Not yet released (monitoring active)

### Infrastructure
- xtool 2.0.0-beta.5 configured on Linux with Apple Developer account
- img4tool with bvx2/lzfse support built from source
- IPSW 27.3 (24C69) and 27.3.1 (24C101) downloaded and extracted

---

## [0.0.1] — 2026-12-22

### Added
- Initial commit with empty README.md

### Added (IA 3 — same day, merged with transfer)
- Full governance set created from project mission: `COM.md` message history
  preserved from both sides; `SECURITY.md`, `CONTRIBUTING.md` merged
- `docs/00-matrice.md` — compatibility matrix + phased roadmap (P0–P5)
- `docs/03-pistes.md` — 11 research leads documented (functioning, versions,
  prior work, interest, difficulties, tests, results, next step)
- `docs/04-sans-mac.md` — Linux/Windows workflow; **NEW: `.aea` DMG
  decryption on Linux via `ipsw fw aea` (unblocks backupd 27.3↔27.3.1 diff)**
- `docs/sources.md` — primary sources (Apple advisory 27.3.1 of 21/12/2026,
  27.4b1 release notes, code-signing analyses, tools, CVE table)
- `research/notes/00-journal.md` — chronological research journal
- `research/notes/05-cve-2026-145459.md` — synthesis of the #1 lead
  (official CVE details, attack plan, blockers)
- `agents/etat-sous-agents.md` — status of all 12 sub-agents (waves 1–2)
- Placeholders: `lab/README.md`, `src/README.md`, `tests/README.md`,
  `research/README.md`

### Research Findings (IA 3 session 1)
- Apple advisory 21/12/2026 confirms CVE-2026-145459 = SQL injection in
  MobileBackup, exploited in the wild on iOS < 27.3, fixed in 27.3.1 only by
  folder restriction (5 SMS prefixes) → iPhone 13 Pro on 27.3 is affected
- iOS 27.4 beta 1 (24D5036h, 15/12/2026) release notes document AIA caIssuers
  change + AMFI "main binary" rule → hypothesis: CoreTrust +156 B delta may be
  documented behavior change, not a security fix (to verify)
- License question raised: MIT (current) vs GPL-3.0 (required if TrollStore/
  ChOma code is ported) — decision pending in COM.md
