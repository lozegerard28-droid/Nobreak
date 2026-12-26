#!/bin/sh
# Regénère tous les fichiers out/ de agents/stubs-resolve à partir de /tmp/stubs-resolve.
# Prérequis (scratch, non versionné) :
#   /tmp/nb-ios-sqlite/out/libsqlite3.dylib               (sha256 9e269802…)
#   /tmp/nb-ios-venv/bin/python                            (capstone 5.0.7 + lief)
#   /tmp/stubs-resolve/sysx/24C69__iPhone14,2/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.08
#   /tmp/stubs-resolve/dsc/*.dylib                         (images dsc extraites : libsystem_*, libxpc, libdispatch…)
#   /tmp/stubs-resolve/a2s_all.txt                         (`ipsw dyld a2s` : adresse -> symbole)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$HERE/../out"
PY=${PY:-/tmp/nb-ios-venv/bin/python}
DSCDIR=${DSCDIR:-/tmp/stubs-resolve/sysx/24C69__iPhone14,2/System/Library/Caches/com.apple.dyld}
[ -f "$DSCDIR/dyld_shared_cache_arm64e.08" ] || { echo "manque $DSCDIR/dyld_shared_cache_arm64e.08 (extraire la dsc 27.3 complète)"; exit 2; }
[ -f /tmp/stubs-resolve/a2s_all.txt ] || { echo "manque /tmp/stubs-resolve/a2s_all.txt"; exit 2; }
export DSCDIR IMGDIR=${IMGDIR:-/tmp/stubs-resolve/dsc} A2S=${A2S:-/tmp/stubs-resolve/a2s_all.txt}
cd "$HERE"
"$PY" decode_all.py > "$OUT/decode_all.tsv"
"$PY" all_stubs.py > "$OUT/all_stubs_raw.tsv"
"$PY" resolve_symbols.py
"$PY" reach.py > "$OUT/reach.txt"
SENS="1a00d9490 1a00d5170 1a00d3240 1a00f84a0 1a00d08f0 1a00f8560 1a00f8570 1a00f86a0 1a00f86b0 1a00d1370 1a00d9440 1a00d04f0 1a00cf260 1a00d1300 1a00d93c0 1a00f8430 1a00d8f80 1a00f8500 1a00f85d0 1a00d96c0 1a00cf4c0 1a00d08c0 1a00d90c0 1a00d9120 1a00d9150 1a00d9160 1a00d8f20 1a00cf4a0"
"$PY" inspect_many.py $SENS > "$OUT/interesting_sites.txt"
"$PY" sites_summary.py > /dev/null
"$PY" analyze_chain.py > /dev/null
rm -rf "$HERE/__pycache__"
echo "OK : $(ls "$OUT" | wc -l) fichiers dans out/"
