#!/usr/bin/env python3
"""scan2.py - BackupAgent2: appelants de fonctions du flux (2e passe) + resolution de stubs/GOT."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
import backupagent_analysis as B  # noqa: E402

OUT = os.path.join(HERE, "..", "out")
a = B.BA()

TARGETS = {
    0x10000cc58: "openWithPath:flags:mode:",
    0x1000546e0: "_removeTemporaryDirectories",
    0x10005495c: "removeTemporaryDirectoriesForAllPersonae",
    0x1000119d8: "_resume",
    0x10001260c: "_resumeAfterFailureUploading",
    0x10001cab8: "_shouldRetry",
    0x10001cb08: "isFinalRetry",
    0x10001cb24: "_retry",
    0x100011488: "_markDatabaseWithSQLiteCompactionFailure:error:",
    0x10000329c: "hasCorruptSQLiteDBs",
    0x1000781bc: "SQLiteFileHandleWithOriginalFileHandle:copiedFileHandle:",
    0x1000782b4: "isSQLiteFile",
    0x10007840c: "closeWithError:",
    0x1000752b8: "MBSQLiteFileHandle fileHandleWithPath:flags:mode:error:",
    0x10001f8dc: "run",
    0x10001f484: "open",
    0x10001f968: "close",
    0x10001eafc: "MBTemporaryPath",
    0x10001ec8c: "mkdtemp_tempdir",
    0x100011488: "_markDatabaseWithSQLiteCompactionFailure:error:",
    0x100077e5c: "removeSQLiteFileAtPath:error:",
    0x100077f10: "removeJournalsForSQLiteFileAtPath:error:",
}

stubs = {
    0x10009e000: "removeSQLiteFileAtPath:error:",  # stub non reconnu par le parseur (resolu a la main)
    0x100094de0: None,
    0x100097ca0: None,
    0x100099c80: None,
    0x100095240: None,
}
for v in stubs:
    if v in a.objc_stubs and a.objc_stubs[v][1]:
        stubs[v] = a.objc_stubs[v][1]

callers = {t: [] for t in TARGETS}
for st in a.functions:
    for ins in a.dis_func(st):
        if ins.mnemonic == "bl":
            try:
                t = int(ins.op_str.lstrip("#"), 16)
            except ValueError:
                continue
            if t in callers:
                callers[t].append((st, ins.address))

with open(os.path.join(OUT, "flow_callers2.txt"), "w") as f:
    def w(s=""):
        print(s)
        f.write(s + "\n")
    for i, (v, name) in enumerate(sorted(TARGETS.items())):
        if v in [0x100011488]:
            pass
        w("== %#x %s" % (v, name))
        for st, at in callers.get(v, []):
            w("   caller %#x (%s) at %#x" % (st, ",".join(sorted(a.imp2sel.get(st, []))), at))
    w()
    w("== stubs")
    for v, sel in stubs.items():
        w("%#x -> objc:%s" % (v, sel))
    w()
    w("== binds/GOT utiles")
    for g in (0x1000f0030, 0x1000f002b8, 0x1000f002f8, 0x1000f0158, 0x1000f00278, 0x100104770, 0x100104768, 0x100104778, 0x100104780):
        w("%#x -> %s" % (g, a.binds.get(g)))
    w()
    w("== objc stubs dont le selector contient Temp/backing/close/remove/compact")
    for v, (selref, sel) in sorted(a.objc_stubs.items()):
        if sel and any(k in sel for k in ("Temp", "backing", "Backing", "compact", "Compact", "removeSQLite", "closeAndRemove")):
            w("%#x -> %s" % (v, sel))
