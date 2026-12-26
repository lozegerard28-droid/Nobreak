#!/bin/sh
# CVE-2026-156329 : (A) PoC forum (meme connexion, writable_schema=ON) ; (B) base forgee
# rouverte par une connexion neuve (READONLY, comme backupd).
W=${WORK:-/tmp/cve156329-check}
cd "$(dirname "$0")/.."
for V in 3540000 3550000; do
  for VAR in poc pocinto; do
    D="$W/poc_${V}_$VAR"; rm -rf "$D"; mkdir -p "$D"
    if [ "$VAR" = pocinto ]; then
      ( ulimit -c 0; "$W/vac_$V" pocinto "$D/in.db" "$D/out.db" ) > "$D/run.log" 2>&1
    else
      ( ulimit -c 0; "$W/vac_$V" poc "$D/in.db" ) > "$D/run.log" 2>&1
    fi
    RC=$?
    echo "=== PoC $V $VAR exit=$RC $(tr '\n' ' ' < "$D/run.log" | cut -c1-200)"
    [ -f "$D/out.db" ] && echo "    out.db size=$(stat -c%s "$D/out.db")"
  done
  for MODE in vac vacinto; do
    for DEF in 0 1; do
      D="$W/db_${V}_${MODE}_$DEF"; rm -rf "$D"; mkdir -p "$D"
      "$W/vac_$V" craft "$D/in.db" > "$D/craft.log" 2>&1 || { echo "$V $MODE def=$DEF CRAFT_FAIL"; cat "$D/craft.log"; continue; }
      if [ "$MODE" = vacinto ]; then
        "$W/vac_$V" vacinto "$D/in.db" "$D/out.db" $DEF > "$D/run.log" 2>&1
      else
        "$W/vac_$V" vac "$D/in.db" $DEF > "$D/run.log" 2>&1
      fi
      RC=$?
      echo "=== base forgee $V $MODE def=$DEF exit=$RC $(tr '\n' ' ' < "$D/run.log" | cut -c1-200)"
    done
  done
done
