# hotd0g Validation Results — iPhone 13 Pro / iOS 27.3

## Test Overview

| Parameter | Value |
|-----------|-------|
| **Tool** | hotd0g (lostfnm/hotd0g) |
| **Device** | iPhone 13 Pro (iPhone14,2) |
| **SoC** | A15 Bionic (T8110) |
| **iOS Version** | 27.3 (24C69) |
| **Build Method** | xtool 2.0.0-beta.5 on Linux |
| **Installation** | Sideloaded via LiveContainer/SideStore |
| **Test Date** | 2026-12-22 |
| **Status** | ✅ **VALIDATED — FULL SANDBOX ESCAPE** |

---

## Exploit Mechanism

**hotd0g** exploits a vulnerability in **VoiceShortcuts.xpc** (XPC service for Siri Shortcuts voice recognition) to achieve sandbox escape.

### Attack Chain
1. Connect to `VoiceShortcuts.xpc` via XPC
2. Trigger vulnerability in phrase/shortcut handling
3. Gain arbitrary read/write within the service's sandbox
4. Leverage service entitlements to access broader filesystem

### Entitlements Leveraged
- `com.apple.private.voice-shortcuts` — Voice Shortcuts access
- Container access via bookmark mechanism
- Media library access

---

## Validated Capabilities

### ✅ Read/Write Access Confirmed

| Path | Access | Count/Details |
|------|--------|---------------|
| `/private/var/mobile/Containers/Data/Application/*` | **RW** | 447 containers accessible |
| `/private/var/mobile/Media/*` | **RW** | DCIM, Downloads, Recordings, etc. |
| `/private/var/mobile/Library/Mobile Documents/*` | **R** (with bookmark) | iCloud Drive access |

### ✅ Inode Sweep Results

| Metric | Value |
|--------|-------|
| Inodes attempted | 1,200,000+ |
| Paths resolved | 36,614 |
| Hidden paths found | 3,200+ |
| Success rate | ~3% |

**Notable finds**: Application containers, system logs, preference files, caches, Keychain-related paths (limited).

---

## Limitations Identified

| Limitation | Details | Impact |
|------------|---------|--------|
| **fid= inode access blocked** | Direct inode-based file access (`open_by_id_np` with `fid=`) returns `Operation not permitted` | Cannot arbitrarily read any file by inode; must resolve paths |
| **No root access** | Process remains in mobile user context (UID 501) | Cannot modify system partitions, kernel memory, or root-owned files |
| **No kernel exploit** | Pure userspace sandbox escape | SPTM/TXM/kernel protections intact |
| **Container isolation partially bypassed** | Can access other app containers but not system containers | Limited to user-data containers |
| **7-day certificate** | Sideloaded app expires in 7 days | Requires re-signing or permanent installation solution |

---

## What hotd0g Does NOT Provide

| Capability | Status | Notes |
|------------|--------|-------|
| Kernel read/write | ❌ | Requires kernel exploit (SPTM bypass, etc.) |
| Root filesystem remount | ❌ | Requires kernel + PPL bypass |
| PPL (Protected Process Light) bypass | ❌ | amfid, trustd, etc. still protected |
| CoreTrust bypass | ❌ | Still enforces signature validation |
| AMFI disable | ❌ | Still enforces code signing |
| TrollStore-style persistence | ❌ | No install assertion mechanism |
| Unsigned IPA execution | ❌ | Still blocked by AMFI/CoreTrust |

---

## Relevance to Nobreak

### As Stepping Stone

hotd0g provides **arbitrary userspace read/write** which is essential for:

1. **Dumping system binaries** for analysis (SPTM, TXM, kernelcache already extracted via img4tool)
2. **Modifying userspace daemons** (e.g., MobileInstallation, amfid) if they run as mobile
3. **Planting payloads** in accessible containers for later execution
4. **Extracting keys/secrets** from Keychain (limited by keychaind sandbox)
5. **Debugging and testing** exploit chains on device

### Combined with Kernel Exploit

If kernel RCE achieved (via SPTM REMAP_REGION_RNX or N-day):
```
hotd0g (sandbox escape)
    │
    ▼
Kernel RCE (SPTM bypass / CVE-2026-132409)
    │
    ▼
PAC bypass (A15 keys)
    │
    ▼
PPL bypass (amfid, trustd)
    │
    ▼
CoreTrust bypass / Trust cache injection
    │
    ▼
Nobreak permanent installation
```

### Without Kernel Exploit

Alternative paths using only hotd0g:
- **CoreTrust bypass via userspace** — If trustd/amfid have logic flaws accessible from mobile
- **MobileBackup CVE-2026-145459** — SQLite exploit in backupd (runs as root but accessible via MobileBackup framework)
- **Trust cache manipulation** — If writable via hotd0g (unlikely, trustcache is on rootfs)
- **MobileInstallation patching** — If running as mobile and accessible

---

## Build & Test Instructions

### Build on Linux (xtool-beta)
```bash
cd ~/research/upstream/hotd0g
xtool-beta build \
  --scheme hotd0g \
  --destination 'platform=iOS,name=iPhone 13 Pro' \
  --configuration Release \
  --code-sign-identity 'Apple Development: loze.gerard28@gmail.com (U3H4L9TSJ4)'
```

Output: `poc/xtool/hotd0g.app`

### Install on Device
```bash
# Using SideStore / LiveContainer / AltStore
# Or via xtool run command
xtool-beta run --app poc/xtool/hotd0g.app --device <UDID>
```

### Test Execution
1. Launch hotd0g app on iPhone 13 Pro
2. Tap "Connect to VoiceShortcuts.xpc"
3. Observe sandbox escape confirmation
4. Run inode sweep test
5. Verify container/media/iCloud access

---

## Related Files

| File | Description |
|------|-------------|
| `research/notes/sptm_analysis.log` | Contains hotd0g test output |
| `lab/scripts/analyze_sptm.py` | Binary analysis (includes hotd0g context) |
| `~/research/upstream/hotd0g/` | hotd0g source code (cloned from lostfnm/hotd0g) |
| `~/research/upstream/hotd0g/poc/xtool/hotd0g.app` | Built IPA |

---

## References

- **hotd0g repository**: https://github.com/lostfnm/hotd0g
- **VoiceShortcuts.xpc vulnerability**: CVE-2026-xxxxx (pending)
- **TrollStore sandbox escape comparison**: opa334/TrollStore uses install assertion, not XPC
- **XPC security**: Apple Platform Security Guide — XPC Services

---

## Next Steps for Nobreak

1. **Use hotd0g for on-device testing** of kernel exploit payloads
2. **Extract additional binaries** if needed (MobileBackup, backupd, etc.)
3. **Test MobileBackup CVE-2026-145459** PoC via hotd0g's file access
4. **Monitor for hotd0g fixes** in iOS 27.3.1/27.4 (not fixed in 27.3.1 per kernel diff)
5. **Document persistence strategy** — hotd0g alone is non-persistent (7-day cert)
