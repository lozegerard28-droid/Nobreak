# src — Nobreak source code

Nobreak is in the research phase. **No installer, daemon, signer, jailbreak payload or user
interface is implemented yet.** The architecture in [`docs/architecture.md`](../docs/architecture.md)
is a design target, not code.

The only program in `src/` is the lab instrument used to reproduce the SQLite behaviour that
`backupd` triggers when it compacts a database (see [`docs/mobilebackup.md`](../docs/mobilebackup.md)):

| Path | Description |
| --- | --- |
| `probe/vacuum_probe.c` | C harness for SQLite 3.54.0 (moved from `lab/sqlite/sim.c`). It crafts databases and runs `VACUUM main INTO` on a fresh `SQLITE_OPEN_READONLY` connection, as `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` does. |
| `probe/Makefile` | Builds `vacuum_probe` against an SQLite 3.54.0 amalgamation. |
| `probe/README.md` | Build and usage notes. |

Build and test from the repository root:

```sh
make -C src/probe AMAL=/tmp/nobreak/sqlite-amalgamation-3540000
sh tests/run_local_smuggling.sh
```

`tests/run_local_smuggling.sh` downloads the SQLite 3.54.0 amalgamation if needed and replays the
whole lab test (SQL smuggling proof + FTS5 CVE-2026-154739 chain under AddressSanitizer).

Field-test helpers that are not part of Nobreak itself live in `lab/tests/` (for example
`inspect_backup.py`, which looks for a smuggled table in a backup copy).

## Planned components (not implemented)

- `installer` — permanent install of IPAs (needs a signature bypass or equivalent first).
- `runtime` — launch of installed apps after reboot.
- `manager` — on-device UI/CLI.
- `post-exploit` — helper executed with the privileges of the entry point (today `backupd` is a
  research target, not a working privilege-escalation chain).

Nothing in this folder should be presented as a working Nobreak until it has been tested on a
device and the protocol in [`lab/tests/`](../lab/tests/README.md) has been followed.
