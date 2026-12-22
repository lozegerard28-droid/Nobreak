# lab/13pro — iPhone 13 Pro firmware parts (not versioned)

Firmware files belong to Apple and are large (kernelcache ≈ 68 MB per version, IPSW ≈ 11 GB).
**They are not tracked in git.** Only the checksums are versioned:

- `SHA256SUMS` — downloaded files (IM4P and kernelcache) for 27.2.1, 27.3, 27.3.1 and 27.4 beta 1
- `kexts/SHA256SUMS` — extracted CoreTrust and AMFI kexts (iOS 17.0, 17.0.1, 26.6.1, 27.0,
  27.2.1, 27.3, 27.3.1, 27.4 beta 1)

## Expected local layout

```text
lab/13pro/
├── 27.2.1-24B156/  {sptm.t8110.release.im4p, txm.iphoneos.release.im4p, kernelcache.release.iphone14,
│                    sptm.macho, txm.macho, kernelcache.bin}
├── 27.3-24C69/     (same files)
├── 27.3.1-24C101/  (same files)
├── 27.4b1-24D5036h/ (same files)
└── kexts/          {*.CoreTrust.macho, *.AMFI.macho}
```

`sptm.macho`, `txm.macho` and `kernelcache.bin` are the LZFSE-decompressed binaries; `*.im4p` and
`kernelcache.release.iphone14` are the files read from the Apple IPSW archive.

## Regenerate

```sh
pip install remotezip lzfse          # or PYTHONPATH=<dir with these modules>
python3 lab/scripts/fetch_13pro_parts.py
python3 lab/scripts/im4p_extract.py lab/13pro/27.3-24C69/sptm.t8110.release.im4p lab/13pro/27.3-24C69/sptm.macho
python3 lab/scripts/im4p_extract.py lab/13pro/27.3-24C69/txm.iphoneos.release.im4p lab/13pro/27.3-24C69/txm.macho
python3 lab/scripts/im4p_extract.py lab/13pro/27.3-24C69/kernelcache.release.iphone14 lab/13pro/27.3-24C69/kernelcache.bin

# list the fileset entries and extract CoreTrust / AMFI
python3 lab/scripts/fileset_extract.py lab/13pro/27.3-24C69/kernelcache.bin --list
python3 lab/scripts/fileset_extract.py lab/13pro/27.3-24C69/kernelcache.bin com.apple.kext.CoreTrust /tmp/CoreTrust.macho
python3 lab/scripts/fileset_extract.py lab/13pro/27.3-24C69/kernelcache.bin com.apple.kext.AMFI /tmp/AMFI.macho
```

The IPSW URLs (iPhone14,2) are in `lab/scripts/fetch_13pro_parts.py`:
27.3 (24C69), 27.3.1 (24C101), 27.2.1 (24B156) and 27.4 beta 1 (24D5036h). `sptm`/`txm`/kernel
SHA-256 for 27.3: see `SHA256SUMS`.

## Using the analysis scripts

The initial analysis scripts (`lab/scripts/analyze_*.py`, `diff_kernels.py`, …) read a flat
"legacy" data layout and write JSON to `research/findings/`:

```sh
mkdir -p /tmp/nobreak-data
# adapt names to what the scripts expect (see lab/config.py):
ln -sf "$PWD/lab/13pro/27.3-24C69/sptm.macho"            /tmp/nobreak-data/sptm.bin
ln -sf "$PWD/lab/13pro/27.3-24C69/txm.macho"             /tmp/nobreak-data/txm.bin
ln -sf "$PWD/lab/13pro/27.3-24C69/kernelcache.bin"       /tmp/nobreak-data/kernelcache.macho
ln -sf "$PWD/lab/13pro/27.3.1-24C101/kernelcache.bin"    /tmp/nobreak-data/kernelcache_27.3.1.macho
ln -sf "$PWD/lab/13pro/27.4b1-24D5036h/kernelcache.bin"  /tmp/nobreak-data/kernelcache_27.4b1.macho
NOBREAK_DATA_DIR=/tmp/nobreak-data python3 lab/scripts/diff_kernels.py
```

`lab/automation/monitor_ios.py` and `run_continuous.sh` use `NOBREAK_LEGACY_ROOT` instead (output
under `<root>/logs`).

## Extracted-binary checks (27.3, decompressed)

| File | SHA-256 |
| --- | --- |
| `27.3-24C69/sptm.macho` | `758c27318a7c330b6d214a0727dbee8f0dad6a69f3459414c042f249453daea1` |
| `27.3-24C69/txm.macho` | `73b6f9667d87b9519964144fa2e05bae633af6923b49160762e5c9a78ce5e7d6` |
| `27.4b1-24D5036h/sptm.macho` | `9c8f7af5b6094545117733eda4b025e1cf3a5b92d7afbf38662365f5e3eadaf9` |
| `27.4b1-24D5036h/txm.macho` | `6f5d512c777e347d39a0bfe9d1d19cd377358f0db86ec4e7b286602a72c53866` |

27.3.1 SPTM/TXM are byte-identical to 27.3 (same IM4P and decompressed hashes).
