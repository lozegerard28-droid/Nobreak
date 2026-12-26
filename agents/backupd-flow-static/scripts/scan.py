#!/usr/bin/env python3
"""scan.py - BackupAgent2 (27.3 / 24C69): appelants des fonctions du flux de compaction SQLite.

Une seule passe sur toutes les fonctions (FunctionStarts) : releve tous les `bl` directs.
Sortie : out/flow_callers.txt
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
import backupagent_analysis as B  # noqa: E402

OUT = os.path.join(HERE, "..", "out")
os.makedirs(OUT, exist_ok=True)

a = B.BA()
print("functions:", len(a.functions), "methods:", len(a.methods), "objc_stubs:", len(a.objc_stubs))

TARGETS = {
    0x10001d6bc: "_compactSQLiteDatabaseAtPath:file:error:",
    0x10001d898: "fileHandleWithPath:flags:mode:error:",
    0x100075e4c: "compactSQLiteDatabaseAtPath:toPath:error:",
    0x10001d5e4: "_fileHandleWithPath:flags:mode:error:",
    0x10001eafc: "MBTemporaryPath (sub_10001eafc)",
    0x10001ec8c: "sub_10001ec8c (mkdtemp /private/var/tmp/backupd-XXX)",
    0x10002e020: "makeTemporaryFilePath",
    0x10002538c: "_temporaryPathForFile:",
    0x100011488: "_markDatabaseWithSQLiteCompactionFailure:error:",
    0x10002d7e8: "sub_10002d7e8 (appelle backingUpSQLiteFileCopyAtPath)",
    0x10006f1f8: "sub_10006f1f8 (test avant isSQLiteFileHandle)",
    0x1000754e4: "isSQLiteFileAtPath:result:error:",
    0x100075650: "isSQLiteFileHandle:result:error:",
    0x100169d74: "SQLiteFileHandleWithOriginalFileHandle:copiedFileHandle:",
}
SELS = [
    "compactSQLiteDatabaseAtPath:toPath:error:",
    "fileHandleWithPath:flags:mode:error:",
    "_fileHandleWithPath:flags:mode:error:",
    "backingUpSQLiteFileCopyAtPath:temporaryPath:",
    "isSQLiteFileHandle:result:error:",
    "SQLiteFileHandleWithOriginalFileHandle:copiedFileHandle:",
    "removeItemAtPath:error:",
    "_compactSQLiteDatabaseAtPath:file:error:",
    "makeTemporaryFilePath",
    "copySQLiteFileAtPath:toPath:error:",
    "initWithEngine:fileHandle:file:",
    "setFlag:",
]

# stubs objc -> cible
stub_by_sel = {}
for va, (selref, sel) in a.objc_stubs.items():
    if sel in SELS:
        stub_by_sel.setdefault(sel, []).append(va)
    if sel and "backingUpSQLiteFileCopy" in sel:
        stub_by_sel.setdefault(sel, []).append(va)
    if sel and "compactSQLiteDatabaseAtPath" in sel:
        stub_by_sel.setdefault(sel, []).append(va)

for sel in SELS:
    print("stub", sel, [hex(v) for v in stub_by_sel.get(sel, [])])
for sel in sorted(stub_by_sel):
    if sel not in SELS:
        print("stub(+)", sel, [hex(v) for v in stub_by_sel[sel]])

all_targets = dict(TARGETS)
for sel, vas in stub_by_sel.items():
    for v in vas:
        all_targets[v] = "objc_stub:" + sel

callers = {t: [] for t in all_targets}
for st in a.functions:
    for ins in a.dis_func(st):
        if ins.mnemonic == "bl":
            try:
                t = int(ins.op_str.lstrip("#"), 16)
            except ValueError:
                continue
            if t in callers:
                callers[t].append((st, ins.address))

with open(os.path.join(OUT, "flow_callers.txt"), "w") as f:
    def w(s=""):
        print(s)
        f.write(s + "\n")
    for t, name in TARGETS.items():
        w("== %#x %s" % (t, name))
        for st, at in callers.get(t, []):
            w("   caller %#x (%s) at %#x" % (st, ",".join(sorted(a.imp2sel.get(st, []))), at))
    w()
    for sel, vas in sorted(stub_by_sel.items()):
        for v in vas:
            w("== stub %#x objc:%s" % (v, sel))
            for st, at in callers.get(v, []):
                w("   caller %#x (%s) at %#x" % (st, ",".join(sorted(a.imp2sel.get(st, []))), at))
    # method list around MBDriveBackupEngine and MBSQLiteFileHandle
    w()
    w("== methods (selectors contenant SQLite / compact / temporary / temporaryPath / engine)")
    for sel, imp, entry in sorted(a.methods, key=lambda x: x[1]):
        if any(k in sel for k in ("SQLite", "compact", "Compact", "Temporary", "temporary", "Retry", "retry")):
            w("%#x  %s" % (imp, sel))
