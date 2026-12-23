#!/usr/bin/env python3
"""
inspect_backup.py - inspect a local iOS backup for the benign SQL-smuggling
test database written by hotd0g.

Usage:
    python3 inspect_backup.py <backup_dir> [--name benign_smuggle.db]

<backup_dir> is the folder that contains Manifest.db, for example:
    ~/ios-backup/<UDID>                              (idevicebackup2 on Linux)
    %USERPROFILE%\\Apple\\MobileSync\\Backup\\<UDID>   (Apple Devices on Windows)
    %APPDATA%\\Apple Computer\\MobileSync\\Backup\\<UDID> (iTunes on Windows)

Plain and encrypted backups are both supported:
  * plain backup   : Manifest.db is SQLite; the script copies it (+ -wal/-shm)
    and reads the Files table.
  * encrypted backup: Manifest.db is not SQLite. The script asks for the backup
    password (typed hidden, not stored), decrypts Manifest.db and only the
    matching file(s) with the optional 'iphone-backup-decrypt' package
    (pip install iphone-backup-decrypt), and runs the same checks.
    The password can also be given non-interactively in the environment
    variable NB_BACKUP_PASSWORD.

What it does:
  * queries the Files table for rows whose relativePath contains the name;
  * for regular files (flags & 1), reads the hashed file (<id[:2]>/<id>) with
    SQLite after PRAGMA writable_schema=ON.  The compacted copy contains a
    table "pwn" AND a view "pwn" with the same name; a normal schema load
    rejects that ("malformed database schema (pwn) - table pwn already
    exists"), so writable_schema=ON is required to read it;
  * prints a verdict per row:
      EXECUTED : table pwn exists and holds 42 -> backupd/BackupAgent2 ran
                 VACUUM and executed the SQL hidden in sqlite_schema.
      ORIGINAL : sha256 equals benign_smuggle.db -> the file is in the backup
                 but was stored as-is (no SQLite compaction).
      OTHER    : the file differs but no pwn table with 42 was found.

Exit status: 0 if at least one row is EXECUTED, 1 otherwise, 2 on setup error.
"""
import argparse
import getpass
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


def check_manifest_exists(backup_dir):
    src = os.path.join(backup_dir, "Manifest.db")
    if not os.path.isfile(src):
        die(
            "Manifest.db not found in %r.\n"
            "  Pass the backup folder itself (the one that contains Manifest.db), e.g.\n"
            "  ~/ios-backup/<UDID> or %%USERPROFILE%%\\Apple\\MobileSync\\Backup\\<UDID>." % backup_dir
        )
    with open(src, "rb") as f:
        head = f.read(len(SQLITE_MAGIC))
    return src, head == SQLITE_MAGIC


def copy_manifest(backup_dir):
    """Copy a plain Manifest.db (+ -wal/-shm) to a temp folder."""
    tmp = tempfile.mkdtemp(prefix="manifest-")
    for suffix in ("", "-wal", "-shm"):
        s = os.path.join(backup_dir, "Manifest.db" + suffix)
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
    """Return (verdict, info) for a (decrypted or plain) backup file copy."""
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


def print_result(label, verdict, info):
    print("backup file  : %s" % label)
    print("sha256       : %s" % info["sha256"])
    if info["error"]:
        print("sqlite note  : %s" % info["error"])
    print("schema       :")
    for t, n, rp, sql in info["schema"]:
        print("    %-5s %-8s rootpage=%-4s %s" % (t, n, rp, sql))
    if info["pwn_rows"] is not None:
        print("SELECT v FROM pwn -> %s" % (info["pwn_rows"],))
    if verdict == "EXECUTED":
        print("VERDICT: EXECUTED - backupd/BackupAgent2 compacted this DB with VACUUM")
        print("         and executed the SQL hidden in sqlite_schema:")
        print("         CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v")
    elif verdict == "ORIGINAL":
        print("VERDICT: ORIGINAL - sha256 equals benign_smuggle.db; the backup stored")
        print("         the file as-is (no SQLite compaction on this path).")
    else:
        print("VERDICT: OTHER - file differs from the original, but no pwn table with 42.")


def process_rows(args, rows, backup):
    """Inspect the matching rows. backup=None: plain backup; else EncryptedBackup."""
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
    scratch = tempfile.mkdtemp(prefix="decrypted-") if backup is not None else None
    try:
        for i, r in enumerate(rows):
            print("=" * 72)
            print("domain       : %s" % r["domain"])
            print("relativePath : %s" % r["relativePath"])
            print("flags        : %s   fileID: %s   metadata_blob=%s B" % (r["flags"], r["fileID"], r["meta_len"]))
            if not (int(r["flags"]) & 1):
                print("not a regular file (flags & 1 == 0) -> skipped")
                continue
            data_path = os.path.join(args.backup_dir, r["fileID"][:2], r["fileID"])
            if backup is None:
                if not os.path.isfile(data_path):
                    print("data file not found: %s" % data_path)
                    print("  (encrypted/incomplete backup, or unexpected layout)")
                    continue
                verdict, info = check_db(data_path)
                label = "%s  (%d bytes)" % (data_path, info["size"])
            else:
                if not os.path.isfile(data_path):
                    print("data file not found: %s" % data_path)
                    print("  (incomplete backup, or unexpected layout)")
                    continue
                out = os.path.join(scratch, "row-%d.db" % i)
                try:
                    backup.extract_file(
                        relative_path=r["relativePath"],
                        domain_like=r["domain"],
                        output_filename=out,
                    )
                except Exception as e:  # noqa: BLE001 - report any decrypt failure, keep going
                    print("decrypt failed: %s: %s" % (type(e).__name__, e))
                    continue
                verdict, info = check_db(out)
                label = "%s  (%d bytes after decryption)" % (data_path, info["size"])
            print_result(label, verdict, info)
            if verdict == "EXECUTED":
                any_exec = True
    finally:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)
    print("=" * 72)
    if any_exec:
        print("OVERALL: SUCCESS - SQL smuggling via VACUUM is confirmed on this device.")
        sys.exit(0)
    print("OVERALL: not confirmed (see rows above).")
    sys.exit(1)


def inspect_encrypted(args):
    try:
        from iphone_backup_decrypt import EncryptedBackup
    except ImportError:
        die(
            "Manifest.db is not a plain SQLite file: this backup is ENCRYPTED.\n"
            "  Reading it needs the optional Python package 'iphone-backup-decrypt'\n"
            "  and the backup password. Install it in a private venv, then rerun\n"
            "  with that Python:\n"
            "    python3 -m venv ~/.venv-backup\n"
            "    ~/.venv-backup/bin/pip install iphone-backup-decrypt\n"
            "    ~/.venv-backup/bin/python %s %s\n"
            "  The password is typed hidden at the prompt and is not stored."
            % (sys.argv[0], args.backup_dir)
        )
    print("Manifest.db is not a plain SQLite file: this backup is ENCRYPTED.")
    print("Decrypting Manifest.db and the matching file(s) with the backup password.")
    password = os.environ.get("NB_BACKUP_PASSWORD")
    if not password:
        password = getpass.getpass("Backup password: ")
    try:
        backup = EncryptedBackup(backup_directory=args.backup_dir, passphrase=password)
    except Exception as e:  # noqa: BLE001
        die("cannot load the encrypted backup: %s: %s" % (type(e).__name__, e))
    manifest_dir = tempfile.mkdtemp(prefix="manifest-")
    try:
        manifest = os.path.join(manifest_dir, "Manifest.db")
        try:
            backup.save_manifest_file(manifest)
        except Exception as e:  # noqa: BLE001
            if type(e).__name__ == "IncorrectPassphraseError" or "passphrase" in str(e).lower():
                die("wrong backup password: %s" % e)
            die("could not decrypt Manifest.db: %s: %s" % (type(e).__name__, e))
        rows = list_rows(manifest, args.name)
        process_rows(args, rows, backup)
    finally:
        shutil.rmtree(manifest_dir, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="Check an iOS local backup (plain or encrypted) for the benign hotd0g SQL-smuggling test DB.")
    ap.add_argument("backup_dir", help="backup folder that contains Manifest.db")
    ap.add_argument("--name", default="benign_smuggle.db", help="relativePath substring to look for (default: benign_smuggle.db)")
    args = ap.parse_args()

    if not os.path.isdir(args.backup_dir):
        die("not a directory: %r" % args.backup_dir)

    _, is_plain = check_manifest_exists(args.backup_dir)
    if is_plain:
        manifest = copy_manifest(args.backup_dir)
        rows = list_rows(manifest, args.name)
        process_rows(args, rows, None)
    else:
        inspect_encrypted(args)


if __name__ == "__main__":
    main()
