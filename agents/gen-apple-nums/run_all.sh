#!/bin/sh
# gen-apple-nums: rebuild tables (optional), payloads (apple + vanilla), validate, lab test.
# Lab only (Linux x86_64); no iPhone.  ~2 min on a cold /tmp/gen-apple-nums (gcc build of sim_xlog).
set -e
cd "$(dirname "$0")"
mkdir -p logs out/payloads
if [ -x /tmp/nb-ios-venv/bin/python ] && [ -f /tmp/nb-ios-sqlite/out/libsqlite3.dylib ] && [ -f /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c ]; then
  /tmp/nb-ios-venv/bin/python extract_ops.py > logs/extract_ops.out
else
  echo "[skip] extract_ops.py (venv/dylib/amalgam missing; bundled out/*.tsv kept)"
fi
python3 validate_payload.py --selftest > logs/selftest.out
python3 gen_stage2.py all --nums apple --emit out/payloads > logs/gen_all_apple.out
python3 gen_stage2.py all --nums vanilla --emit out/payloads > logs/gen_all_vanilla.out
python3 validate_payload.py out/payloads/xlog_gadget_apple.bin --nums apple --expect out/payloads/xlog_gadget_apple.json > logs/validate_xlog_gadget_apple.out
python3 validate_payload.py out/payloads/xlog_gadget_vanilla.bin --nums vanilla --expect out/payloads/xlog_gadget_vanilla.json > logs/validate_xlog_gadget_vanilla.out
python3 lab_test.py > logs/lab_test.out
grep -E "SUMMARY|SELFTEST|exit=" logs/selftest.out logs/lab_test.out | tail -5
echo "run_all: done"
