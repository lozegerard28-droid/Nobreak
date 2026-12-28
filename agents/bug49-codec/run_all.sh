#!/bin/sh
# run_all.sh - bug49-codec (vague 27) : rejeu complet ; exit 0 = tout verifie.
# Labo Linux x86_64, SQLite 3.54.0 (amalgame /tmp/nb-sq), ASan ; statique 27.3
# via la table d'opcodes du depot. AUCUN test iPhone (directive d367d03).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/bug49-codec}
cd "$HERE"
mkdir -p logs "$W"
fail=0
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then echo "  ok   $d"; else echo "  FAIL $d"; fail=1; fi; }

echo "== 0. build (binaire 3.54.0 instrumente + ASan)"
if [ ! -x "$W/sqlite3_trace_asan" ] || [ ! -x "$W/sqlite3_plain" ]; then
  WORK="$W" sh build.sh > logs/build.txt 2>&1 || { echo "build.sh failed (logs/build.txt)"; exit 1; }
fi
ls -l "$W/sqlite3_trace_asan" "$W/sqlite3_plain" | awk '{print "  "$NF}'

echo "== 1. modele Python : varints, PoC amont 2.2 rejoue au bit pres"
( cd tools && python3 model.py > ../logs/model_selftest.txt 2>&1 ) || fail=1
python3 tools/genroot.py "$W/stock.sql" > logs/stock_gen.txt 2>&1
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 "$W/sqlite3_trace_asan" "$W/stock.sql" > "$W/stock.out" 2> "$W/stock.err"
r=$?
echo "  stock ASan rc=$r : $(grep -m1 'WRITE of size' "$W/stock.err")"
check "stock : rc ASan 134 (WRITE 323)" [ "$r" = 134 ]
( cd tools && python3 check_model.py "$W/stock.err" > ../logs/check_model.txt 2>&1 ); r=$?
cat logs/check_model.txt | sed 's/^/  /' | tail -4
check "modele = binaire (PM 330/331, 330/330, colcopy src=7 n=323 dst=332)" [ "$r" = 0 ]

echo "== 2. langage du flux copie et de la fenetre (window.py)"
( cd tools && python3 window.py > ../logs/window.txt 2>&1 ); r=$?
cat logs/window.txt | sed 's/^/  /'
check "window.py : cas attendus" [ "$r" = 0 ]
check "0x00 interdit ; 0x01 seul interdit ; 0x01 fin de varint OK" sh -c "grep -q '^01 .*got=True' logs/window.txt && grep -q '^410141 .*got=False' logs/window.txt && grep -q '^00 .*got=False' logs/window.txt"
( cd tools && python3 - <<'PY' > ../logs/delta01.txt 2>&1
from model import put_varint, u64, phrase_merge
left  = put_varint(92) + b"\x00"
right = put_varint(102) + put_varint(u64(2**64-3)) + put_varint(3) + b"\x00"
ev=[]; out, ok = phrase_merge(left, right, 11, 0, 0, ev)
print("saves [100,95,96] ->", out.hex())
right = put_varint(102) + put_varint(u64(2**64-3)) + put_varint(4) + b"\x00"
ev=[]; out, ok = phrase_merge(left, right, 11, 0, 0, ev)
print("saves [100,95,97] ->", out.hex())
PY
); r=$?
cat logs/delta01.txt | sed 's/^/  /'
check "delta 0 -> octet 0x00 (660000) ; delta 1 -> octet 0x01 (660100)" sh -c "grep -q 'saves \[100,95,96\] -> 660000' logs/delta01.txt && grep -q 'saves \[100,95,97\] -> 660100' logs/delta01.txt"

echo "== 3. encodeur : fuzz modele (200 suites aleatoires de valeurs)"
( cd tools && python3 - <<'PY' > ../logs/fuzz.txt 2>&1
import random, sys
from encode import encode_stream, V0_EVEN, V0_ODD
from model import put_varint
random.seed(20261228)
fails=0; tot=0
for it in range(200):
    m=random.randint(1,40)
    vals=[]
    for _ in range(m):
        k=random.random()
        v = random.randint(2,127) if k<0.5 else (random.randint(2,2000) if k<0.8 else random.randint(2,2**40))
        vals.append(v)
    S=b"".join(put_varint(v) for v in vals)
    v0 = V0_EVEN if it%2 else V0_ODD
    tot+=1
    r=encode_stream(S, v0)
    if not r["ok"]: fails+=1
print("fuzz: tot=%d fails=%d" % (tot, fails))
PY
); r=$?
cat logs/fuzz.txt | sed 's/^/  /'
check "fuzz 200/200 ok (model)" sh -c "grep -q 'fuzz: tot=200 fails=0' logs/fuzz.txt"

echo "== 4. encodeur cible : longueurs 1..32 (parite, m, u=v0)"
( cd tools && python3 - <<'PY' > ../logs/targets_model.txt 2>&1
import random
from encode import encode_target
from window import parse_window
random.seed(7)
fails=[]
for n in range(1,33):
    T=bytes(random.randint(2,127) for _ in range(n))
    ok,why=parse_window(T)
    if not ok: continue
    try:
        r=encode_target(T)
        assert r["ok"]
        print("T len=%2d m=%2d v0=%d |S|=%3d dst=%3d R=%3d" % (n, r["m"], r["v0"], len(r["S"]), r["dst"], r["R"]))
    except Exception as e:
        fails.append((n,str(e)))
print("targets: fails=%d" % len(fails))
PY
); r=$?
grep -E "len= ?(1|2|3|8|24|32) |targets:" logs/targets_model.txt | sed 's/^/  /'
check "cibles 1..32 toutes placables (fails=0)" sh -c "grep -q 'targets: fails=0' logs/targets_model.txt"
( cd tools && python3 - <<'PY' > ../logs/mix.txt 2>&1
from encode import encode_target
T = b"\x81\x01" + b"\x41"*3 + b"\xff\x7f" + b"\x02"*4   # varints 2/3 octets melanges
r = encode_target(T)
print("mix len=%d m=%d v0=%d ok=%s S=%s" % (len(T), r["m"], r["v0"], r["ok"], r["S"].hex()))
PY
); r=$?
cat logs/mix.txt | sed 's/^/  /'
check "cible mixte multi-octets encodable" sh -c "grep -q 'ok=True' logs/mix.txt"

echo "== 5. VdbeOp : analyse statique (table Apple 27.3 du depot + prefixes)"
( cd tools && python3 vdbe_slots.py > ../logs/vdbe_slots.txt 2>&1 ); r=$?
sed -n '1,8p' logs/vdbe_slots.txt | sed 's/^/  /'
tail -6 logs/vdbe_slots.txt | sed 's/^/  /'
check "vdbe_slots.py : 192 opcodes Apple ; 126 accessibles en 1 octet ; slot Noop 40 o encodable" sh -c "grep -q 'Apple 27.3 : 192 opcodes' logs/vdbe_slots.txt && grep -q 'accessibles comme 1er octet seul (2..127) : 126' logs/vdbe_slots.txt && grep -q 'slot complet Noop 40 o : ok=True' logs/vdbe_slots.txt"

echo "== 6. binaire 3.54.0 ASan : cibles reelles au debut du voisin (memoire)"
for spec in "47 47" "bd7f bd7f" "01 01" "4141414141414141 41x8"; do
  set -- $spec
  hex=$1; lbl=$2
  python3 tools/binary_check.py "$hex" --target --work "$W" > "logs/bin_mem_$lbl.txt" 2>&1; r=$?
  echo "  T=$lbl : $(grep -E 'colcopy n=|RESULT' logs/bin_mem_$lbl.txt | tr '\n' ' ')"
  check "memoire T=$lbl : OK (colcopy + WRITE + debut voisin = T)" [ "$r" = 0 ]
done
grep "region" logs/bin_mem_47.txt | sed 's/^/  /'
grep "region" logs/bin_mem_bd7f.txt | sed 's/^/  /'

echo "== 7. binaire 3.54.0 ASan : chemin chaine (VACUUM main INTO READONLY + schema forge)"
python3 tools/binary_check.py 47 --target --vacuum --work "$W" > logs/bin_vac_47.txt 2>&1; r=$?
echo "  VACUUM T=47 : $(grep -E 'colcopy n=|RESULT' logs/bin_vac_47.txt | tr '\n' ' ')"
check "VACUUM READONLY T=47 : OK (WRITE 25, sqlite3RunVacuum/execSql)" [ "$r" = 0 ]

echo "== done: $([ $fail = 0 ] && echo 'ALL OK' || echo FAILURES)"
exit $fail
