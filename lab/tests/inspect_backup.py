#!/usr/bin/env python3
"""
inspect_backup.py - inspect a local (unencrypted) iOS backup for the
benign SQL-smuggling test database written by hotd0g.

Usage:
    python3 inspect_backup.py <backup_dir> [--name benign_smuggle.db]

<backup_dir> is the folder that contains Manifest.db, for example:
    ~/ios-backup/<UDID>                              (idevicebackup2 on Linux)
    %USERPROFILE%\\Apple\\MobileSync\\Backup\\<UDID>   (Apple Devices on Windows)
    %APPDATA%\\Apple Computer\\MobileSync\\Backup\\<UDID> (iTunes on Windows)

What it does:
  * copies Manifest.db (+ -wal/-shm if present) to a temp folder and queries
    the Files table for rows whose relativePath contains the name;
  * for regular files (flags & 1), opens the hashed file (<id[:2]>/<id>) and
    reads it with SQLite after PRAGMA writable_schema=ON.  The compacted copy
    contains a table "pwn" AND a view "pwn" with the same name; a normal
    schema load rejects that ("malformed database schema (pwn) - table pwn
    already exists"), so writable_schema=ON is required to read it;
  * prints a verdict per row:
      EXECUTED : table pwn exists and holds 42 -> backupd/BackupAgent2 ran
                 VACUUM and executed the SQL hidden in sqlite_schema.
      ORIGINAL : sha256 equals benign_smuggle.db -> the file is in the backup
                 but was stored as-is (no SQLite compaction).
      OTHER    : the file differs but no pwn table with 42 was found.

Exit status: 0 if at least one row is EXECUTED, 1 otherwise, 2 on setup error.
"""
import argparse
import hashlib
import os
import shutil
import sqlite3
import sys
import tempfile

# sha256 of lab/tests/benign_smuggle.db
ORIG_SHA256 = "d6b00a42790af5ebd65910669d36f43e343b44e22793db575043a99a3f7e16ce"
SQLITE_MAGIC = b"SQLite format 3\x00"


def die(msg, code=2):
    print("ERROR: " + msg, file=sys.stderr)
    sys.exit(code)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def open_manifest_copy(backup_dir):
    src = os.path.join(backup_dir, "Manifest.db")
    if not os.path.isfile(src):
        die(
            "Manifest.db not found in %r.\n"
            "  Pass the backup folder itself (the one that contains Manifest.db), e.g.\n"
            "  ~/ios-backup/<UDID> or %%USERPROFILE%%\\Apple\\MobileSync\\Backup\\<UDID>." % backup_dir
        )
    with open(src, "rb") as f:
        head = f.read(len(SQLITE_MAGIC))
    if head != SQLITE_MAGIC:
        die(
            "Manifest.db is not a plain SQLite file: the backup is probably ENCRYPTED\n"
            "  (first 16 bytes: %s).\n"
            "  Turn 'Encrypt local backup' OFF, make a new unencrypted local backup,\n"
            "  then rerun this script.\n"
            "  - Apple Devices / iTunes (Windows): device > General > Backups >\n"
            "    uncheck 'Encrypt local backup' (asks for the backup password).\n"
            "  - Linux (libimobiledevice): `idevicebackup2 encryption off` (if supported),\n"
            "    or use Apple Devices on Windows for this test." % head.hex()
        )
    tmp = tempfile.mkdtemp(prefix="manifest-")
    for suffix in ("", "-wal", "-shm"):
        s = src + suffix
        if os.path.exists(s):
            shutil.copy2(s, os.path.join(tmp, "Manifest.db" + suffix))
    return os.path.join(tmp, "Manifest.db")


def list_rows(manifest_path, name):
    con = sqlite3.connect(manifest_path)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            "SELECT fileID, domain, relativePath, flags, length(file) AS meta_len "
            "FROM Files WHERE relativePath LIKE ? ORDER BY domain, relativePath",
            ("%" + name + "%",),
        ).fetchall()
    finally:
        con.close()
    return rows


def check_db(path):
    """Return (verdict, info) for a copied backup file."""
    info = {
        "sha256": sha256_file(path),
        "size": os.path.getsize(path),
        "schema": [],
        "pwn_rows": None,
        "error": None,
    }
    tmp = tempfile.mkdtemp(prefix="smuggle-")
    dst = os.path.join(tmp, "check.db")
    shutil.copy2(path, dst)
    con = None
    verdict = "OTHER"
    try:
        con = sqlite3.connect(dst)
        con.execute("PRAGMA writable_schema=ON")
        info["schema"] = [
            (r[0], r[1], r[2], r[3])
            for r in con.execute(
                "SELECT type, name, rootpage, substr(sql, 1, 80) "
                "FROM sqlite_schema ORDER BY rowid"
            ).fetchall()
        ]
        has_table = any(t == "table" and n == "pwn" for t, n, _, _ in info["schema"])
        if info["sha256"] == ORIG_SHA256:
            # untouched original: the fake table row exists in sqlite_schema, but
            # "SELECT v FROM pwn" would resolve to the view pwn (no column v).
            verdict = "ORIGINAL"
        else:
            if has_table:
                try:
                    info["pwn_rows"] = [
                        r[0] for r in con.execute("SELECT v FROM pwn ORDER BY rowid").fetchall()
                    ]
                except sqlite3.Error as e:
                    info["error"] = "SELECT v FROM pwn failed: %s" % (e,)
            if has_table and info["pwn_rows"] is not None and 42 in info["pwn_rows"]:
                verdict = "EXECUTED"
    except sqlite3.Error as e:
        info["error"] = "%s: %s" % (type(e).__name__, e)
        if info["sha256"] == ORIG_SHA256:
            verdict = "ORIGINAL"
    finally:
        if con is not None:
            con.close()
        shutil.rmtree(tmp, ignore_errors=True)
    return verdict, info


def main():
    ap = argparse.ArgumentParser(description="Check an iOS local backup for the benign hotd0g SQL-smuggling test DB.")
    ap.add_argument("backup_dir", help="backup folder that contains Manifest.db")
    ap.add_argument("--name", default="benign_smuggle.db", help="relativePath substring to look for (default: benign_smuggle.db)")
    args = ap.parse_args()

    if not os.path.isdir(args.backup_dir):
        die("not a directory: %r" % args.backup_dir)

    manifest = open_manifest_copy(args.backup_dir)
    rows = list_rows(manifest, args.name)
    if not rows:
        print("NO ROW FOUND in Manifest.db with relativePath LIKE '%%%s%%'." % args.name)
        print("Check that:")
        print("  1. hotd0g was rebuilt with the patch and the 'Write benign_smuggle.db' button was pressed")
        print("     (the log must show: write ok=True ... size=28672);")
        print("  2. the local backup ran to completion AFTER the file was written;")
        print("  3. you are pointing at the right backup folder (the one just created).")
        sys.exit(1)

    print("Manifest rows matching %r: %d" % (args.name, len(rows)))
    any_exec = False
    for r in rows:
        print("=" * 72)
        print("domain       : %s" % r["domain"])
        print("relativePath : %s" % r["relativePath"])
        print("flags        : %s   fileID: %s   metadata_blob=%s B" % (r["flags"], r["fileID"], r["meta_len"]))
        if not (int(r["flags"]) & 1):
            print("not a regular file (flags & 1 == 0) -> skipped")
            continue
        data_path = os.path.join(args.backup_dir, r["fileID"][:2], r["fileID"])
        if not os.path.isfile(data_path):
            print("data file not found: %s" % data_path)
            print("  (encrypted/incomplete backup, or unexpected layout)")
            continue
        verdict, info = check_db(data_path)
        print("backup file  : %s  (%d bytes)" % (data_path, info["size"]))
        print("sha256       : %s" % info["sha256"])
        if info["error"]:
            print("sqlite note  : %s" % info["error"])
        print("schema       :")
        for t, n, rp, sql in info["schema"]:
            print("    %-5s %-8s rootpage=%-4s %s" % (t, n, rp, sql))
        if info["pwn_rows"] is not None:
            print("SELECT v FROM pwn -> %s" % (info["pwn_rows"],))
        if verdict == "EXECUTED":
            any_exec = True
            print("VERDICT: EXECUTED - backupd/BackupAgent2 compacted this DB with VACUUM")
            print("         and executed the SQL hidden in sqlite_schema:")
            print("         CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v")
        elif verdict == "ORIGINAL":
            print("VERDICT: ORIGINAL - sha256 equals benign_smuggle.db; the backup stored")
            print("         the file as-is (no SQLite compaction on this path).")
        else:
            print("VERDICT: OTHER - file differs from the original, but no pwn table with 42.")
    print("=" * 72)
    if any_exec:
        print("OVERALL: SUCCESS - SQL smuggling via VACUUM is confirmed on this device.")
        sys.exit(0)
    print("OVERALL: not confirmed (see rows above).")
    sys.exit(1)


if __name__ == "__main__":
    main()
