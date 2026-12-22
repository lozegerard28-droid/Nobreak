# Verification of the initial research transfer — 2026-12-22 (IA 3)

Review of the claims found in the initial transfer (`README.md`, `CHANGELOG.md`, `docs/`,
`research/notes/session_summary.json`, first `COM.md` messages) against the device log and the
lab evidence. Nothing was deleted: the original logs stay in `research/notes/`, the messages stay
in `COM.md`. This file records the corrections.

| # | Original claim | Status | Correction / evidence |
| --- | --- | --- | --- |
| 1 | hotd0g = "VALIDATED — FULL SANDBOX ESCAPE" (COM 19:30, README, CHANGELOG, `docs/hotd0g-validation.md`) | **Overstated** | Observed: XPC connection to `VoiceShortcuts.xpc`; sandbox tokens giving read-write on `Containers/Data/Application` and `Media`, read-only on `Library/Mobile Documents` after a bookmark. `uid=501`, no root, `Library` not reached, `fid=` refused on `Media`. No write was performed. This is container/Media access, not a full sandbox escape or arbitrary filesystem access. See rewritten `docs/hotd0g-validation.md`. |
| 2 | "447 app containers accessible" | **Imprecise** | 447 **directory entries were listed** in `/private/var/mobile/Containers/Data/Application`; access to the contents of each container was not individually tested. |
| 3 | "iCloud Drive access" (RW implied) | **Wrong** | `Library/Mobile Documents`: token `read` only, 75 entries listed, after consuming a bookmark token. No write test. |
| 4 | "36,614 paths resolved, 3,200+ hidden"; notable finds incl. "Keychain-related paths" | **Partly supported** | Log supports 1,200,000 inodes attempted, 36,614 resolved, 3,261 hidden, 4.61 s, map of 73,200 paths; breakdown: Media 26,795/0, extensions 3,946/677, user Library 3,851/2,518, other apps' containers 1,635/2, app groups 276/43, others 111/21. "Keychain-related paths" is not in the logged breakdown. |
| 5 | SPTM: `REMAP_REGION_RNX` "at index 40" is a critical bypass target; 41-entry function ID table | **Lead only** | Strings `sptm_remap_region_rnx`, `sptm_prepare_region_for_remapping`, `SPTM_FUNCTIONID_REMAP_REGION_RNX` exist in SPTM 27.3 and are absent from 27.2.1 (checked with `strings`). The function-ID dispatch table has not been located; no handler analysis; no flaw shown. The "function ID table" in the old doc is a list of names, not a located dispatch table. |
| 6 | TXM: QA automation / "PCC research build" strings = "potential debug/privilege paths" | **Strings only** | Strings `developer mode enabled due to QA automation`, `developer mode enabled due to PCC research build`, `/chosen/manifest-properties`, `QA automation property` are present in TXM 27.3 (the QA/PCC strings are absent from 27.2.1). No control-flow analysis, no trigger, production reachability unknown. |
| 7 | "TXM (Type Enforcement / Trusted Execution Monitor)"; "CoreTrust (userspace policy daemon)" | **Terminology errors** | TXM is the Trusted Execution Monitor. CoreTrust is a kernel extension (kext), not a userspace daemon; userspace trust evaluation is done by `trustd`/`amfid`. |
| 8 | Kernel 27.3 → 27.3.1: "zero code changes — all CVE-2026-132409, 145402, 145396 still open on 27.3" | **First half true, second half wrong** | 27.3 vs 27.3.1: identical code (934 bytes in 27 metadata areas only). But CVE-2026-132409, CVE-2026-145402 and CVE-2026-145396 are **fixed in 27.3** per Apple's security note (with CVE-2026-113926 etc.); they are not open on 27.3. 27.3.1 fixes only boringssl, MobileBackup (CVE-2026-145459) and WebKit. |
| 9 | "iOS 27.4 beta: not yet released" | **Outdated** | 27.4 beta 1 (24D5036h) was released on 15 Dec 2026; SPTM `820.80.2`, kernel `xnu-13432.80.42~40`. Lab data exists in `lab/13pro/27.4b1-24D5036h`. |
| 10 | CVE-2026-145459 "possibly exploited (Citizen Lab)" | **Needs exact wording** | Apple: "may have been exploited in an extremely sophisticated attack against specific targeted individuals on versions of iOS before iOS 27.3". Credits: Maddie Stone (OpenAI) and Bill Marczak (Citizen Lab). Discovered in the 27.3.1 notes; 27.3 is affected. CVSS 7.0 / CWE-89 are from CISA-ADP, not Apple. |
| 11 | Personal data | **Removed** | An Apple Development identity (personal e-mail + team ID) was in `docs/hotd0g-validation.md`; removed. The team ID in research notes (bundle `XTL-…`) was replaced by `<TEAM_ID>`. |
| 12 | Hard-coded author paths | **Removed** | Legacy scripts (`lab/scripts/*.py`, `lab/automation/*`) used a hard-coded author home path (`/home/<user>/Jailbreak_13Pro`). The 9 scripts updated by the other session now use `lab/config.py`; the remaining two use `NOBREAK_LEGACY_ROOT`; the personal fallback in `lab/config.py` was removed; logs use `<legacy-root>`. Old `COM.md` messages are left verbatim. |
| 13 | README logo `docs/assets/logo.png` | **Broken link** | File does not exist; the reference was removed in the rewritten README. |
| 14 | README toolchain: "img4tool custom (bvx2/lzfse)" | **Not verified** | Extraction in this corpus used `ipsw` (blacktop) and Python `lzfse` (`lab/scripts/im4p_extract.py`); the rewritten README lists the tools actually used. |
| 15 | Goal statement: "TrollStore-like solution… a full kernel jailbreak is not required" | **Wrong priority** | The main goal is the most complete jailbreak possible on iOS 27.3; a new TrollStore-like permanent installer is a bonus track. Corrected in `README.md` and `CHANGELOG.md`. |

## Facts confirmed as written

- Kernel 27.3 vs 27.3.1: identical code, metadata-only differences (934 bytes, 27 areas).
- SPTM and TXM 27.3.1 are byte-identical to 27.3.
- hotd0g device counters (447 entries, 75 entries, 24 entries, 1,200,000 / 36,614 / 3,261 / 4.61 s,
  73,200 paths).
- 27.3.1 fixes only boringssl, MobileBackup and WebKit; hotd0g is not listed in 27.3 or 27.3.1.
- hotd0g is a pure userland access tool (no root, no kernel exploit).
