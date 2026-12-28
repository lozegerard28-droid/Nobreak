#!/bin/sh
# run_all.sh - rejoue les verifications de memxdel-lab (exit 0 = tout OK).
# Prereqs : gcc, /tmp/nb-sq/sqlite-amalgamation-3540000 (amalgame vanilla),
#           /tmp/nb-ios-venv (capstone 5.0.7 + LIEF 1.0.0), /tmp/nb/ios/libsqlite3.dylib
#           (27.3, sha256 9e269802...).
# Labo Linux x86_64 + statique 27.3 seulement ; aucun test iPhone (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
W=${WORK:-/tmp/memxdel-lab}
mkdir -p "$HERE/logs" "$W"
LOG="$HERE/logs/run_all.txt"
: > "$LOG"
say() { echo "$@" | tee -a "$LOG"; }
fail=0

[ -f "$LIB" ] || { say "FAIL libsqlite3 manquant: $LIB"; exit 1; }

say "== 1. build du harnais memtest (SQLite 3.54.0 vanilla, internes visibles, -DNDEBUG)"
sh "$HERE/build.sh" >> "$LOG" 2>&1 || { say "FAIL build.sh"; exit 1; }
say "ok   memtest construit ($(wc -c < "$W/memtest") octets)"

say "== 2. layout Mem vanilla 3.54.0 (memtest layout)"
"$W/memtest" layout > "$HERE/logs/lab_layout.txt" 2>&1
cat "$HERE/logs/lab_layout.txt" >> "$LOG"
grep -q '^sizeof(Mem)=56$' "$HERE/logs/lab_layout.txt" || { say "FAIL sizeof(Mem)!=56"; fail=$((fail+1)); }
grep -q 'xDel=48' "$HERE/logs/lab_layout.txt" || { say "FAIL xDel!=48"; fail=$((fail+1)); }
grep -q '^COLNAME_N=5$' "$HERE/logs/lab_layout.txt" || { say "FAIL COLNAME_N!=5"; fail=$((fail+1)); }
grep -q '^nResColumn=2 nResAlloc=2$' "$HERE/logs/lab_layout.txt" || { say "FAIL nResColumn/nResAlloc"; fail=$((fail+1)); }
say "ok   sizeof(Mem)=56, xDel=+0x30, COLNAME_N=5, aColName = 2x5 Mem"

say "== 3. (a) LECTURE : Mem falsifie MEM_Str -> sqlite3_column_name"
"$W/memtest" read > "$HERE/logs/lab_read.txt" 2>&1
cat "$HERE/logs/lab_read.txt" >> "$LOG"
grep -q 'eq=1 str=SECRET-0123456789-ABCDEF' "$HERE/logs/lab_read.txt" || { say "FAIL read colname"; fail=$((fail+1)); }
grep -q 'name_after_step_eq=1' "$HERE/logs/lab_read.txt" || { say "FAIL read after step"; fail=$((fail+1)); }
grep -q 'decltype0=DECLT' "$HERE/logs/lab_read.txt" || { say "FAIL read decltype slot"; fail=$((fail+1)); }
say "ok   (a) z choisi renvoye tel quel par sqlite3_column_name / column_decltype (API C seulement)"

say "== 4. (b) xDel : Mem MEM_Dyn + xDel=sonde -> appel a la finalisation seulement"
"$W/memtest" xdel > "$HERE/logs/lab_xdel.txt" 2>&1
cat "$HERE/logs/lab_xdel.txt" >> "$LOG"
grep -q 'calls_after_step=0' "$HERE/logs/lab_xdel.txt" || { say "FAIL xdel after step"; fail=$((fail+1)); }
grep -q 'calls_after_reset=0' "$HERE/logs/lab_xdel.txt" || { say "FAIL xdel after reset"; fail=$((fail+1)); }
grep -q 'calls_after_finalize=1 arg_ok=1' "$HERE/logs/lab_xdel.txt" || { say "FAIL xdel after finalize"; fail=$((fail+1)); }
say "ok   (b) xDel(z) appele 1x a sqlite3_finalize, argument z exact"

say "== 5. (c) zMalloc : Mem MEM_Null + szMalloc=64 + zMalloc=choisi -> free arbitraire"
"$W/memtest" zmalloc > "$HERE/logs/lab_zmalloc.txt" 2>&1
cat "$HERE/logs/lab_zmalloc.txt" >> "$LOG"
grep -q 'alloc_before_finalize_same=0' "$HERE/logs/lab_zmalloc.txt" || { say "FAIL zmalloc before"; fail=$((fail+1)); }
grep -q 'same_after_finalize=1' "$HERE/logs/lab_zmalloc.txt" || { say "FAIL zmalloc reuse"; fail=$((fail+1)); }
grep -q 'victim_byte0=0x50' "$HERE/logs/lab_zmalloc.txt" || { say "FAIL zmalloc overwrite"; fail=$((fail+1)); }
say "ok   (c) sqlite3_free(zMalloc choisi) a la finalisation ; l'allocation suivante (meme classe) reprend le bloc"

say "== 5b. (c-entree>=1) Mem non premier : son champ db n'est jamais lu (db=0 OK)"
"$W/memtest" zmalloc_db0 > "$HERE/logs/lab_zmalloc_db0.txt" 2>&1
cat "$HERE/logs/lab_zmalloc_db0.txt" >> "$LOG"
grep -q 'same_after_finalize=1' "$HERE/logs/lab_zmalloc_db0.txt" || { say "FAIL zmalloc_db0 reuse"; fail=$((fail+1)); }
grep -q 'victim_byte0=0x50' "$HERE/logs/lab_zmalloc_db0.txt" || { say "FAIL zmalloc_db0 overwrite"; fail=$((fail+1)); }
say "ok   (c-entree>=1) une entree > 0 libere zMalloc avec le db de aColName[0] (db=0 dans la charge)"

say "== 6. (c-SQL) la liberation arbitraire est exploitable par une allocation SQL (randomblob)"
"$W/memtest" zmalloc_sql > "$HERE/logs/lab_zmalloc_sql.txt" 2>&1
cat "$HERE/logs/lab_zmalloc_sql.txt" >> "$LOG"
grep -q 'victim32_before=0x56' "$HERE/logs/lab_zmalloc_sql.txt" || { say "FAIL zmalloc_sql before"; fail=$((fail+1)); }
AFTER=$(sed -n 's/.*victim32_after=0x\([0-9a-fA-F]*\).*/\1/p' "$HERE/logs/lab_zmalloc_sql.txt")
[ -n "$AFTER" ] && [ "$AFTER" != "56" ] || { say "FAIL zmalloc_sql after ($AFTER)"; fail=$((fail+1)); }
say "ok   (c-SQL) SELECT randomblob(62) reutilise le bloc libere (octet 32 : 0x56 -> 0x$AFTER)"

say "== 7. (c2) zMalloc avec db = faux sqlite3 (tampon zero) -> free arbitraire sans vrai db"
"$W/memtest" zmalloc_fakedb > "$HERE/logs/lab_zmalloc_fakedb.txt" 2>&1
cat "$HERE/logs/lab_zmalloc_fakedb.txt" >> "$LOG"
grep -q 'same_after_finalize=1' "$HERE/logs/lab_zmalloc_fakedb.txt" || { say "FAIL fakedb reuse"; fail=$((fail+1)); }
grep -q 'victim_byte0=0x50' "$HERE/logs/lab_zmalloc_fakedb.txt" || { say "FAIL fakedb overwrite"; fail=$((fail+1)); }
say "ok   (c2) db = buffer zero de 2 Kio suffit (lookaside vide, pnBytesFreed NULL)"

say "== 8. (c3) faux db + pnBytesFreed -> *pnBytesFreed += taille (primitive d'addition)"
"$W/memtest" pnbytes > "$HERE/logs/lab_pnbytes.txt" 2>&1
cat "$HERE/logs/lab_pnbytes.txt" >> "$LOG"
grep -q 'counter_before=0' "$HERE/logs/lab_pnbytes.txt" || { say "FAIL pnbytes before"; fail=$((fail+1)); }
grep -q 'counter_after=64' "$HERE/logs/lab_pnbytes.txt" || { say "FAIL pnbytes after"; fail=$((fail+1)); }
say "ok   (c3) *pnBytesFreed += 64 (xSize) — addition 32 bits a une adresse choisie"

say "== 8b. (c4) faux db + lookaside -> *(u64*)cible = pFree (ecriture 8 o choisie)"
"$W/memtest" lookaside_write > "$HERE/logs/lab_lookaside_write.txt" 2>&1
cat "$HERE/logs/lab_lookaside_write.txt" >> "$LOG"
grep -q 'target_after=0x1122334455667788 expected=0x1122334455667788 match=1' "$HERE/logs/lab_lookaside_write.txt" || { say "FAIL lookaside write"; fail=$((fail+1)); }
say "ok   (c4) branche lookaside de sqlite3DbNNFreeNN : ecriture de 8 octets choisis a l'adresse zMalloc"

say "== 9. (d) MEM_Agg + faux FuncDef -> xFinalize(&ctx) (x0 = pile, pas un pointeur choisi)"
"$W/memtest" agg > "$HERE/logs/lab_agg.txt" 2>&1
cat "$HERE/logs/lab_agg.txt" >> "$LOG"
grep -q 'calls=1 ' "$HERE/logs/lab_agg.txt" || { say "FAIL agg call"; fail=$((fail+1)); }
grep -q 'ctx_pmem_eq_mem=1 ctx_pfunc_eq_def=1' "$HERE/logs/lab_agg.txt" || { say "FAIL agg ctx"; fail=$((fail+1)); }
say "ok   (d) xFinalize(&ctx) : ctx sur la pile (pMem = Mem corrompu, pFunc = faux FuncDef)"

say "== 10. statique 27.3 (check_273.py)"
if "$PY" "$HERE/tools/check_273.py" > "$HERE/logs/check_273.txt" 2>&1; then
  cat "$HERE/logs/check_273.txt" >> "$LOG"
  say "ok   check_273.py exit 0 ($(tail -1 "$HERE/logs/check_273.txt"))"
else
  cat "$HERE/logs/check_273.txt" >> "$LOG"
  say "FAIL check_273.py"; fail=$((fail+1))
fi

if [ "$fail" -eq 0 ]; then say "== ALL OK"; else say "== FAILURES: $fail"; fi
exit "$fail"
