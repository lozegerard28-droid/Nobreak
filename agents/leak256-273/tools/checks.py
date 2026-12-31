#!/usr/bin/env python3
"""checks.py - verify the leak256-273 lab logs (exit 0 iff all checks pass).

Inputs (produced by run_all.sh):
  logs/sim_main.txt : ./sim_l256      (provenance + class-256 reuse + Fts5Config overlap)
  logs/sim_vtab.txt : ./sim_l256 vtab-overlap (Fts5FullTable / vtab overlap)
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
LOGS = os.path.join(HERE, "..", "logs")
main_txt = open(os.path.join(LOGS, "sim_main.txt")).read()
vtab_txt = open(os.path.join(LOGS, "sim_vtab.txt")).read()
lines_main = main_txt.splitlines()
lines_vtab = vtab_txt.splitlines()

ok = 0
fail = 0

def check(cond, msg):
    global ok, fail
    if cond:
        ok += 1
        print("ok   " + msg)
    else:
        fail += 1
        print("FAIL " + msg)

def find(lines, prefix):
    return [l for l in lines if prefix in l]

def has_line(lines, *subs):
    return any(all(s in l for s in subs) for l in lines)

# ---- 0. environment ----
check(has_line(lines_main, "lookaside pStart=", "sz=1200 szTrue=1200 nSlot=123"),
      "lab lookaside: sz=1200 szTrue=1200 nSlot=123 (30 big + 93 small)")
check(has_line(lines_main, "sizeof: sqlite3=824 Vdbe=344 Op=40 Mem=56 Fts5Config=256"),
      "lab struct sizes: sqlite3=824 Vdbe=344 Op=40 Mem=56 Fts5Config=256")

# ---- 1. global allocators of class 256 (outside lookaside) ----
check(has_line(lines_main, "direct_malloc64_251", "xz=1 req=251 block=256 alive=1"),
      "direct sqlite3_malloc64(251) -> XZone class 256 (req=251)")
check(has_line(lines_main, "concat250_func_reg", "xz=1 req=251 block=256 alive=1", "match=1"),
      "concat(X'250') result reg: XZone class 256, 250 chosen bytes + NUL")
check(has_line(lines_main, "concat255_func_reg", "xz=1 req=256 block=256 alive=1", "match=1", "nul@255=1"),
      "concat(X'255') result reg: XZone class 256, 255 chosen bytes + NUL")
check(has_line(lines_main, "concat_ws240_func_reg", "xz=1 req=241 block=256 alive=1", "match=1"),
      "concat_ws('', X'120', X'120'): XZone class 256 (240 bytes)")
l_hex = find(lines_main, "L256 hex_250")
check(has_line(l_hex, "reg[2]", "xz=1 req=251 block=256 alive=1"),
      "hex(zeroblob(125)): XZone class 256 reg (250 hex chars)")
l_up = find(lines_main, "L256 upper_250")
check(has_line(l_up, "reg[2]", "xz=1 req=251 block=256 alive=1"),
      "upper(250 bytes): XZone class 256 reg")
l_rep = find(lines_main, "L256 replace_250")
check(has_line(l_rep, "reg[2]", "xz=1 req=251 block=256 alive=1"),
      "replace(250 bytes): XZone class 256 reg")
l_gc = find(lines_main, "L256 group_concat_250")
check(has_line(l_gc, "reg[3]", "xz=1 req=251 block=256 alive=1"),
      "group_concat(250 bytes): StrAccum(db=0) XZone class 256 reg")
check(has_line(lines_main, "group_concat_var250_result", "req=256 block=256 alive=1", "match=1"),
      "group_concat(v,s) variable sep: 250 chosen bytes in class 256 (req=256)")
l_gcv = find(lines_main, "L256 group_concat_var250 ")
check(has_line(l_gcv, "reg[3]", "look=0 xz=1"), "group_concat variable-sep result is NOT in lookaside")

# ---- 2. DbMallocRawNN path (nothing in XZone while lookaside has free big slots) ----
l_printf = find(lines_main, "L256 printf_250 ")
check(len(l_printf) > 0 and not any("xz=1" in l for l in l_printf),
      "printf('%s', 250 bytes): all registers in lookaside (StrAccum.db != 0)")
l_op = find(lines_main, "L256 concat_op_250 ")
check(len(l_op) > 0 and not any("xz=1" in l for l in l_op),
      "X'250' || '': all registers in lookaside (OP_Concat -> sqlite3VdbeMemGrow -> DbMallocRawNN)")
check(has_line(lines_main, "lookaside_exhaust held="),
      "lookaside exhaustion test ran")
check(has_line(lines_main, "concatop_exhaust_result reg[1]", "look=0 req=252 block=256 alive=1 n=250"),
      "after exhausting the big lookaside slots: OP_Concat 250 -> XZone class 256 (req=252)")

# ---- 3. reuse of a freed 256-o block ----
check(has_line(lines_main, "reuse_concat victim_alloc", "req=256 block=256 alive=1") and
      has_line(lines_main, "reuse_concat victim_free", "req=256 block=256 alive=0"),
      "reuse_concat: victim 256-o block allocated (Fts5Config class) then freed")
check(has_line(lines_main, "reuse_concat rc=100 reg=2 same_block=1", "req=251 block=256 alive=1", "content_match=1 nul=1"),
      "reuse_concat: freed block returned to concat (reg=2) with 250 chosen bytes + NUL")
check(has_line(lines_main, "reuse_gc rc=100 reg=3 same_block=1", "req=256 block=256 alive=1", "content_match=1"),
      "reuse_gc: freed block returned to group_concat (reg=3) with 250 chosen bytes")

# ---- 4. FTS5: vtab leak -> pConfig -> db -> pVdbe -> aOp ; Fts5Config overlap ----
check(has_line(lines_main, "fts5_vtab_obj", "xz=1 req=72 block=80 alive=1"),
      "Fts5FullTable (leaked vtab) is XZone class 80 (req=72, 0x48)")
check(has_line(lines_main, "fts5_vtab=", "xz=1 req=256 block=256 alive=1", "db_ok=1 nCol=1"),
      "Fts5Config (pConfig) is XZone class 256 (req=256); pConfig->db == db")
l_chain = find(lines_main, "L256 chain ")
check(len(l_chain) == 1 and "db.pVdbe=0x" in l_chain[0] and "aOp=0x" in l_chain[0] and "db.pVdbe=(nil)" not in l_chain[0],
      "pointer chain pConfig->db->pVdbe->aOp resolves in memory (non-NULL)")
check(has_line(lines_main, "fts5_overlap rc=100 reg=2 same_block=1 content_match=1"),
      "fts5_overlap: freed Fts5Config (256 o) reclaimed by concat reg=2 with 250 chosen bytes")
check(has_line(lines_main, "fts5_overlap Fts5Config.db_chosen=1 t.pTok_chosen=1 t.pApi1_chosen=1 zName_chosen=1"),
      "fts5_overlap: Fts5Config fields db, zName, t.pTok, t.pApi1 overwritten with chosen bytes")

# ---- 5. vtab-overlap mode (Fts5FullTable itself) ----
check(has_line(lines_vtab, "fts5_vtab_obj", "xz=1 req=72 block=80 alive=1"),
      "vtab-overlap: Fts5FullTable is XZone class 80 (req=72)")
check(has_line(lines_vtab, "vtab_overlap rc=100 reg=2 same_block=1 content_match=1"),
      "vtab-overlap: freed vtab reclaimed by concat(X'79') reg=2, 79 chosen bytes")
m_p = [l for l in lines_vtab if " vtab_overlap pModule=" in l]
m_e = [l for l in lines_vtab if "vtab_overlap expect_pConfig=" in l]
def field(line, key):
    return line.split(key)[1].split()[0]
check(len(m_p) == 1 and len(m_e) == 1 and field(m_p[0], "pConfig=") == field(m_e[0], "expect_pConfig="),
      "vtab-overlap: Fts5Table.pConfig (+0x18) = chosen bytes")

print("checks: %d ok, %d FAIL" % (ok, fail))
sys.exit(1 if fail else 0)
