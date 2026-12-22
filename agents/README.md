# agents — agent reports

This folder keeps the reports of the research agents. Working copies of some reports also live
next to the raw evidence in `lab/`; the archived copies here carry a header that points to the
working copy.

## Legacy-claim verification

- [`verification-legacy-transfer.md`](verification-legacy-transfer.md) — review of the claims
  from the initial research transfer and the first COM.md messages (hotd0g, SPTM, TXM, kernel
  diff, CVEs), with corrections and evidence.

## Archived reports from the 13 Pro research corpus (2026-12-22)

| Report | Working copy | Subject |
| --- | --- | --- |
| [`vacuum-smuggling-lab.md`](vacuum-smuggling-lab.md) | `lab/sqlite/README.md` | SQL smuggling through `VACUUM INTO`, FTS5 ASan chain, negative tests |
| [`fts5-exploitability.md`](fts5-exploitability.md) | `lab/exploit/fts5/RAPPORT.md` | Characterisation of the FTS5 overflow (read/write sizes, malloc slack) |
| [`sqlite-primitives.md`](sqlite-primitives.md) | `lab/sqlite-prim/RAPPORT.md` | Apple `libsqlite3` 3.54.0 options, `fts3_tokenizer`, modules |
| [`apple-sqlite-primitives.md`](apple-sqlite-primitives.md) | `lab/exploit/apple/RAPPORT.md` | Disassembly checks in Apple's `libsqlite3`, neighbouring CVEs |
| [`post-rce.md`](post-rce.md) | `lab/exploit/post-rce/RAPPORT.md` | What root + backupd/BackupAgent2 entitlements do and do not allow |
| [`backupd-environment.md`](backupd-environment.md) | `lab/backupd/env/RAPPORT.md` | backupd / BackupAgent2 launchd plists, entitlements, sandbox profile |
| [`backupd-profile.md`](backupd-profile.md) | `lab/backupd/prof/RAPPORT.md` | 27.3.1 fix analysis, call sites, SQLite detection criteria |
| [`device-test-protocols.md`](device-test-protocols.md) | `lab/tests/README.md` | Safe on-device protocols (hotd0g Library, benign SQL smuggling) |

## Later work

Sub-agents launched after 2026-12-22 write their reports in `agents/<name>/RAPPORT.md`. Each
report must state what is fact (reproduced), what is hypothesis, the files concerned and the next
step.

## Sous-agents du 2026-12-22 (vague IA 1)

| Dossier / fichier | Sujet |
| --- | --- |
| [`kernel-274-diff/RAPPORT.md`](kernel-274-diff/RAPPORT.md) | Diff noyau 27.3 → 27.4 bêta 1 : kexts, fonctions, chaînes, candidats N-day (statique) |
| [`sptm-remap/RAPPORT.md`](sptm-remap/RAPPORT.md) | SPTM 27.3 : tables de dispatch, slot 51 `REMAP_REGION_RNX`, handler, validation |
| [`sqlite-stronger/RAPPORT.md`](sqlite-stronger/RAPPORT.md) | 7 écritures hors bornes via `VACUUM` + `SELECT` smuggled ; CVE-2026-154740 (272 o) |
| [`web-watch-2026-12-22.md`](web-watch-2026-12-22.md) | Veille publique du 22/12/2026 (versions, jailbreaks, TrollStore, CVE, hotd0g) |
