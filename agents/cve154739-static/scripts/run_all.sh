#!/bin/sh
# cve154739-static — reproduction (statique seule ; aucun test iPhone).
# Prérequis : /tmp/nb-ios-sqlite/out/libsqlite3.dylib (sha256 9e269802...),
#             /tmp/nb-ios-venv/bin/python (capstone 5.0.7 + lief),
#             amalgames /tmp/nb-sq/sqlite-amalgamation-3540000 et -3550000 (optionnels).
set -eu
cd "$(dirname "$0")"
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb-ios-sqlite/out/libsqlite3.dylib}
if [ ! -f "$LIB" ]; then
  echo "libsqlite3.dylib absent : lancer agents/ios-sqlite/extract_libsqlite3.sh d'abord" >&2
  exit 1
fi
mkdir -p ../out
"$PY" check_cve154739_static.py > ../out/check_cve154739_static.txt
# extrait annexe : handler pgsz désassemblé (0x19e8ed318..0x19e8ed354)
"$PY" - "$LIB" > ../out/pgsz_handler_disasm.txt <<'EOF'
import sys, lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
path = sys.argv[1]
data = open(path, "rb").read()
m = lief.MachO.parse(path).at(0)
segs = [(s.virtual_address, s.virtual_address + s.virtual_size, s.file_offset, s.file_size) for s in m.segments]
def off(va):
    for v0, v1, fo, fs in segs:
        if v0 <= va < v1: return fo + (va - v0)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for a in range(0x19e8ed318, 0x19e8ed358, 4):
    for i in md.disasm(data[off(a):off(a)+4], a):
        print("%#x: %-8s %s" % (i.address, i.mnemonic, i.op_str))
EOF
sh source_checks.sh > /dev/null
echo "run_all: OK" >> ../out/check_cve154739_static.txt
cat ../out/check_cve154739_static.txt
cat ../out/source_diffs.txt
echo "run_all OK"
