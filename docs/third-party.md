# Third-party projects, credits and licenses

Nobreak does not redistribute upstream repositories, Apple firmware or Apple binaries. They are
cloned or extracted locally for analysis and are excluded from git (`.gitignore`). The table
below lists the external projects referenced by the research.

| Project | Author | License | How Nobreak uses it |
| --- | --- | --- | --- |
| [TrollStore](https://github.com/opa334/TrollStore) (incl. ChOma) | opa334 / Lars Fröder | TrollStore: MIT, with third-party components listed in its `LICENSE` (including BSD-4-Clause parts); ChOma: MIT | Reference for installation and signing architecture. No TrollStore code is copied into `src/` today |
| [hotd0g](https://github.com/lostfnm/hotd0g) | lostfnm | GPL-3.0 | Sandbox access tool tested on the iPhone. `lab/tests/hotd0g-write-db.patch` is a local patch against hotd0g and follows the same license (GPL-3.0) |
| [Dopamine](https://github.com/opa334/Dopamine) | opa334 / Lars Fröder | MIT | Reference for rootless jailbreak and SPTM userland work. Not vendored |
| [momentarius](https://github.com/staturnz/momentarius) | staturnz | MIT | Reference (PPL/SPTM research on A12/A13). Not vendored |
| [SQLite](https://sqlite.org/) 3.54.0 amalgamation | SQLite developers (public domain) | Public domain | Downloaded at test time by `tests/run_local_smuggling.sh`; not vendored |
| [ipsw](https://github.com/blacktop/ipsw) | blacktop | see upstream | Firmware extraction and disassembly (not redistributed) |
| [xtool](https://github.com/xtool-org/xtool) | xtool-org | see upstream | Build/sign on Linux with the user's own Apple ID (not redistributed) |
| [remotezip](https://github.com/gtsystem/python-remotezip) / [lzfse](https://github.com/lzfse/lzfse) Python bindings | upstream authors | see upstream | Helper libraries for `lab/scripts/fetch_13pro_parts.py` and `im4p_extract.py` |
| Ghidra | NSA | Apache-2.0 | Optional reverse-engineering tool |

## Reference documents

- Apple, "About the security content of iOS 27.3 and iPadOS 27.3":
  <https://support.apple.com/en-us/150141>
- Apple, "About the security content of iOS 27.3.1 and iPadOS 27.3.1":
  <https://support.apple.com/en-us/150281>
- Lars Fröder (opa334), POC 2026 slides "iOS Jailbreaking: From P(PL)ast to PreS(PTM)ent":
  <https://powerofcommunity.net/uploads/2026/slides/2571ef7659fc95df.pdf> (linked, not
  redistributed; see `research/docs/README.md`)
- Omer Gull (Check Point Research), "SELECT code_execution FROM * USING SQLite", DEF CON 27 /
  Black Hat 2019 — historical reference for SQLite query hijacking.

## Attribution in derivative work

If code from hotd0g (GPL-3.0) is reused or distributed, the GPL-3.0 terms apply to that code.
TrollStore, ChOma, Dopamine and momentarius are MIT-licensed; keep their copyright notices if
code is reused. Nobreak's own code is MIT (see `LICENSE`).
