#!/bin/sh
# run_all.sh - bug49-xzone (vague 27) : rejeu complet ; exit 0 = tout verifie.
# Labo Linux x86_64 uniquement (SQLite 3.54.0 + XZone simule). Aucun test
# iPhone (directive d367d03). Prerequis : gcc, python3, amalgame 3.54.0
# (/tmp/nb-sq/sqlite-amalgamation-3540000, sinon telecharge par build.sh).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/bug49-xzone}
cd "$HERE"
mkdir -p logs "$W"
fail=0
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then echo "  ok   $d"; else echo "  FAIL $d"; fail=1; fi; }
inerr() { grep -q "$1" "logs/$2.err"; }

echo "== 0. build (sim49, sqlite3_354, sqlite3_354_asan)"
if [ ! -x "$W/sim49" ] || [ ! -x "$W/sqlite3_354" ] || [ ! -x "$W/sqlite3_354_asan" ]; then
  WORK="$W" sh build.sh > "$W/build.log" 2>&1 || { echo "build.sh failed (see $W/build.log)"; exit 1; }
fi
echo "  ok   binaires presents dans $W"

echo "== 1. cas de reference (XZone simule)"
{
  python3 exp.py case vac_N300 300
  python3 exp.py case vac_N950 950
  python3 exp.py case vac_N1800 1800
  python3 exp.py case vac_N4000 4000
  python3 exp.py case vac_300_950 300 --n2 950
  python3 exp.py case vac_N5066 5066
  python3 exp.py case vac_n3 300 --nrows 3 --query "CREATE TABLE IF NOT EXISTS pwn AS SELECT count(*) FROM n CROSS JOIN t2 WHERE t2 MATCH 'aa* NEAR bb*'"
  python3 exp.py case vac3_300 300 --n3 300 --query "CREATE TABLE IF NOT EXISTS pwn AS SELECT rowid FROM t2 WHERE t2 MATCH 'aa* NEAR bb* NEAR cc*'"
  python3 exp.py plain plain_300 300
  python3 exp.py plain plain_1800 1800
} > logs/run_cases.txt 2>&1
cat logs/run_cases.txt | sed 's/^/  /' | cut -c1-160

echo "== 2. N=300 : tampon aaOut[0] en bac 384 (chunk 16, bidx 2), voisin = aaOut 'bb' (bidx 3)"
check "N=300 : req=360 block=384 tiny chunk=16 bidx=2 off=333 len=323 beyond_block=272" \
  sh -c "grep -q 'NBWRITE tag=colcopy .* len=323 src=.* req=360 block=384 zone=tiny chunk=16 bidx=2 off=333 end=656' logs/vac_N300.err"
check "N=300 : bloc suivant = aaOut 'bb' vivant (seq 1304, req=360)" \
  sh -c "grep -q 'NBWRITE after_blocks owner_bidx=2: \[3=live .*tag=aaOut req=360\]' logs/vac_N300.err"
check "N=300 : VACUUM rc=0, pas de rapport allocateur (absorption XZone)" \
  sh -c "grep -q 'rc=0' logs/vac_N300.out && ! grep -q 'XZSIM ABORT' logs/vac_N300.err"

echo "== 3. reference ASan (3.54.0) sur la meme base : WRITE 323 dans sqlite3RunVacuum"
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 timeout 60 "$W/sqlite3_354_asan" \
  "file:$W/cases/vac_N300.db?mode=ro" \
  "PRAGMA trusted_schema=ON; VACUUM main INTO '$W/cases/o_asan.db';" \
  > logs/asan_vac300.out 2> logs/asan_vac300.err
rc=$?
echo "  ASan rc=$rc : $(grep -m1 'WRITE of size' logs/asan_vac300.err)"
check "ASan : rc=134, WRITE of size 323 (fts3ColumnlistCopy), pile sqlite3RunVacuum" \
  sh -c "[ $rc = 134 ] && grep -q 'WRITE of size 323 at' logs/asan_vac300.err && grep -q 'fts3ColumnlistCopy' logs/asan_vac300.err && grep -q 'sqlite3RunVacuum' logs/asan_vac300.err"

echo "== 4. objets vivants du bac (toujours AVANT aaOut1)"
check "N=950 (bac 1024, chunk 17) : Pager 904 (bidx 0) + VdbeMakeReady 928 (bidx 1) avant aaOut1 (bidx 2)" \
  sh -c "grep -q 'NBWRITE chunk_live chunk=17 .*\[bidx=0 seq=[0-9]* tag=- req=904 .*\[bidx=1 seq=[0-9]* tag=- req=928 .*\[bidx=2 seq=[0-9]* tag=aaOut req=1008' logs/vac_N950.err"
check "N=1800 (bac 2048, chunk 9) : aOp 2000 (instruction FTS3 en cache, bidx 2) avant aaOut1 (bidx 3)" \
  sh -c "grep -q 'NBWRITE bin_live block=2048 .*tag=aOp req=2000 delta=-2048\].*tag=aaOut req=1856 delta=0' logs/vac_N1800.err"
check "N=4000 (bac 4096, chunk 21) : aOp 4000 (instruction smuggled, bidx 1) avant aaOut1 (bidx 2)" \
  sh -c "grep -q 'NBWRITE chunk_live chunk=21 .*tag=aOp req=4000 delta=-4096\].*tag=aaOut req=4056 delta=0' logs/vac_N4000.err"

echo "== 5. tailles mixtes / bornes de bac : voisin = frais ou libre, jamais un objet vivant"
check "N1=300 N2=950 : apres aaOut1 = bloc frais (3=fresh)" \
  sh -c "grep -q 'NBWRITE after_blocks owner_bidx=2: \[3=fresh\]' logs/vac_300_950.err"
check "N=5066 (bac 5120, small) : apres aaOut1 = bloc libre (3=free), pas de metadonnees inline" \
  sh -c "grep -q 'NBWRITE after_blocks owner_bidx=2: \[3=free\]' logs/vac_N5066.err"

echo "== 6. variantes : 3 termes NEAR et boucle CROSS JOIN"
check "3 termes : 2 debordements - cc -> frais (bidx 5), puis aa -> bb vivant (bidx 3)" \
  sh -c "[ \$(grep -c 'NBWRITE tag=colcopy' logs/vac3_300.err) = 2 ] && grep -q 'NBWRITE after_blocks owner_bidx=4: \[5=fresh\]' logs/vac3_300.err && grep -q 'NBWRITE after_blocks owner_bidx=2: \[3=live .*tag=aaOut req=360\]' logs/vac3_300.err"
check "CROSS JOIN 3 lignes : 3 debordements (aaOut, frais, aaOut) - echange LIFO des blocs" \
  sh -c "[ \$(grep -c 'NBWRITE tag=colcopy' logs/vac_n3.err) = 3 ] && grep -q 'NBWRITE after_blocks owner_bidx=3: \[4=fresh\]' logs/vac_n3.err"

echo "== 7. MATCH simple READONLY (sans VACUUM) : meme schema"
check "plain N=300 : aaOut1 bidx 1 (apres Vdbe 344 bidx 0), voisin aaOut 'bb' bidx 2" \
  sh -c "grep -q 'NBWRITE tag=colcopy .* len=323 src=.* req=360 block=384 zone=tiny chunk=17 bidx=1 off=333 end=656' logs/plain_300.err && grep -q 'NBWRITE after_blocks owner_bidx=1: \[2=live .*tag=aaOut req=360\]' logs/plain_300.err"
check "plain N=1800 : aOp 2000 (instruction FTS3 en cache) bidx 1 avant aaOut1 bidx 2" \
  sh -c "grep -q 'NBWRITE chunk_live chunk=9 .*tag=aOp req=2000 delta=-2048\].*tag=aaOut req=1856 delta=0' logs/plain_1800.err"

echo "== 8. balayage des bornes de bac (320 valeurs de N) : jamais de voisin vivant non-aaOut"
Ns=""
for B in 320 384 448 512 640 768 896 1024 1280 1536 1792 2048 2560 3072 3584 4096 5120 6144 7168 8192; do
  for d in $(seq 45 60); do Ns="$Ns $((B-d))"; done
done
python3 tools/nscan.py logs/nscan_bounds.txt $Ns > /dev/null 2>&1
naa=$(grep -c "after: \[[0-9]=live.*tag=aaOut" logs/nscan_bounds.txt)
nfresh=$(grep -c "after: \[[0-9]=fresh" logs/nscan_bounds.txt)
nfree=$(grep -c "after: \[[0-9]=free" logs/nscan_bounds.txt)
nother=$(grep "after:" logs/nscan_bounds.txt | grep "=live" | grep -vc "tag=aaOut")
echo "  320 lignes : aaOut=$naa fresh=$nfresh free=$nfree autre_vivant=$nother"
check "320 = aaOut+fresh+free et 0 voisin vivant non-aaOut" \
  sh -c "[ $naa -gt 0 ] && [ $((naa+nfresh+nfree)) = 320 ] && [ $nother = 0 ]"

echo "== done: $([ $fail = 0 ] && echo 'ALL OK' || echo FAILURES)"
exit $fail
