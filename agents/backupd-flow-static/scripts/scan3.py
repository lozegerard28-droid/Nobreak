#!/usr/bin/env python3
"""scan3.py - BackupAgent2: appelants par SELECTEUR (via stubs objc et IMP directs)."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
import backupagent_analysis as B  # noqa: E402

OUT = os.path.join(HERE, "..", "out")
a = B.BA()

# selector -> [stub va] (stubs sans nom retrouves via desassemblage manuel)
sel2stub = {}
stub2sel = {}
for va, (selref, sel) in a.objc_stubs.items():
    if sel:
        sel2stub.setdefault(sel, []).append(va)
        stub2sel[va] = sel
# stubs particuliers (parse du nom echoue) : retrouves a la main
manual = {0x10009e000: "removeSQLiteFileAtPath:error:"}
for va, sel in manual.items():
    sel2stub.setdefault(sel, []).append(va)
    stub2sel[va] = sel

sel2imp = {}
for sel, imp, entry in a.methods:
    sel2imp.setdefault(sel, []).append(imp)

SELS = [
    "openWithPath:flags:mode:",
    "fileHandleWithPath:flags:mode:error:",
    "_fileHandleWithPath:flags:mode:error:",
    "_compactSQLiteDatabaseAtPath:file:error:",
    "compactSQLiteDatabaseAtPath:toPath:error:",
    "copySQLiteFileAtPath:toPath:error:",
    "removeSQLiteFileAtPath:error:",
    "removeJournalsForSQLiteFileAtPath:error:",
    "isSQLiteFileHandle:result:error:",
    "isSQLiteFileAtPath:result:error:",
    "closeWithError:",
    "closeAndRemoveFileWithError:",
    "makeTemporaryFilePath",
    "backingUpSQLiteFileCopyAtPath:temporaryPath:",
    "_shouldRetry",
    "_retry",
    "isFinalRetry",
    "removeItemAtPath:error:",
    "SQLiteFileHandleWithOriginalFileHandle:copiedFileHandle:",
    "initWithOriginalFileHandle:copiedFileHandle:",
    "_markDatabaseWithSQLiteCompactionFailure:error:",
    "hasCorruptSQLiteDBs",
    "fileForTemporaryPath:",
    "_removeTemporaryDirectories",
    "removeTemporaryDirectoriesForAllPersonae",
    "calculateFreeListRatioForDatabase:outRatio:error:",
    "setAttributes:ofSQLiteFileAtPath:error:",
    "lastModifiedForSQLiteFileAtPath:time:error:",
    "allSQLiteFilesAtPath:",
    "removeAllSQLiteFilesAtPath:",
    "fileHandle",
    "path",
]

# cibles : stubs objc + IMPs des selecteurs + fonctions nues
target_sel = {}
for va, sel in stub2sel.items():
    target_sel[va] = "stub:" + sel
for sel in SELS:
    for imp in sel2imp.get(sel, []):
        target_sel.setdefault(imp, "imp:" + sel)
for va in (0x10001eafc, 0x10001ec8c, 0x1000546e0, 0x10005495c, 0x10000cc58):
    target_sel.setdefault(va, "fn:%#x" % va)

hits = {k: [] for k in target_sel}
for st in a.functions:
    for ins in a.dis_func(st):
        if ins.mnemonic == "bl":
            try:
                t = int(ins.op_str.lstrip("#"), 16)
            except ValueError:
                continue
            if t in hits:
                hits[t].append((st, ins.address))

with open(os.path.join(OUT, "flow_callers3.txt"), "w") as f:
    def w(s=""):
        print(s)
        f.write(s + "\n")
    for sel in SELS:
        w("== selector %s" % sel)
        w("   stubs: %s   imps: %s" % ([hex(v) for v in sel2stub.get(sel, [])], [hex(v) for v in sel2imp.get(sel, [])]))
        seen = set()
        for va, tag in target_sel.items():
            if tag == "stub:" + sel or tag == "imp:" + sel:
                for st, at in hits[va]:
                    key = (st, at)
                    if key in seen:
                        continue
                    seen.add(key)
                    w("   caller %#x (%s) at %#x  via %s %#x" % (st, ",".join(sorted(a.imp2sel.get(st, []))), at, tag.split(":")[0], va))
    w()
    for va in (0x10001eafc, 0x10001ec8c, 0x1000546e0, 0x10005495c, 0x10000cc58):
        w("== fn %#x" % va)
        for st, at in hits.get(va, []):
            w("   caller %#x (%s) at %#x" % (st, ",".join(sorted(a.imp2sel.get(st, []))), at))
