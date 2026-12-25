# Outils — rootless-data

Scripts statiques (kernelcache 27.3 `lab/13pro/27.3-24C69/kernelcache.bin`, capstone via `/tmp/nb-ios-venv/bin/python`).

| Script | Rôle |
| --- | --- |
| `kernel_disasm.py A B` | désassemble la plage `[A, B)` du kext `com.apple.security.sandbox` avec annotations de chaînes (adrp+add). |
| `kernel_const_strings.py A B` | extrait les chaînes `[ -~]{3,}` d'une plage du kext sandbox (sert à `sources/class_paths_273_strings.txt`). |
| `kernel_flag_xrefs.py` | recherche les références de données aux fonctions rootless et les contextes de `movk #0x8000, lsl #16` (constante cred `0x80000008`). |
| `probe_rootless_kernel.py` | (déjà dans `agents/post-root-273/tools/`) entitles AMFI, contrôle xattr, listes de classes. |
