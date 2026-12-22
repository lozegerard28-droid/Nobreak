# Nobreak Architecture

> **Status (2026-12-22, IA 3): conceptual design only.** None of the modules described below
> (Installer, Runtime, Manager, daemon, TrustCache manager) exists in this repository. The chains
> are intended research directions, not validated exploits. For proven results and open leads,
> read [`state-of-play.md`](state-of-play.md) first. The main goal is the most complete jailbreak
> possible on iOS 27.3; the permanent installer is a bonus track.

## High-Level Design

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           NOBREAK SYSTEM ARCHITECTURE                       │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌──────────────────┐    ┌──────────────────┐    ┌──────────────────┐      │
│  │   INSTALLER      │    │   RUNTIME        │    │   MANAGER        │      │
│  │   (IPA → System) │    │   (App Launch)   │    │   (UI/CLI)       │      │
│  └────────┬─────────┘    └────────┬─────────┘    └────────┬─────────┘      │
│           │                       │                       │                 │
│           ▼                       ▼                       ▼                 │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │                     NOBREAK CORE (Rootless Daemon)                   │  │
│  │  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐    │  │
│  │  │  Signer     │ │  Injector   │ │  Persist    │ │  TrustCache │    │  │
│  │  │  (CoreTrust │ │  (dyld/DYLD_│ │  (Launchd/  │ │  Manager    │    │  │
│  │  │   Bypass)   │ │   INSERT)   │ │   UserLaunch)│ │  (Optional) │    │  │
│  │  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘    │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
│           │                       │                       │                 │
│           ▼                       ▼                       ▼                 │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │                      KERNEL EXPLOIT LAYER (Optional)                 │  │
│  │  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐    │  │
│  │  │  SPTM       │ │  PAC        │ │  PPL        │ │  CoreTrust  │    │  │
│  │  │  Bypass     │ │  Bypass     │ │  Bypass     │ │  Bypass     │    │  │
│  │  │  (REMAP_    │ │  (A15 Keys) │ │  (amfid/    │ │  (Trust    │    │  │
│  │  │   REGION_   │ │             │ │   trustd)   │ │   Cache)    │    │  │
│  │  │   RNX)      │ │             │ │             │ │             │    │  │
│  │  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘    │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Component Specifications

### 1. Installer Module
**Goal**: Install IPA permanently without 7-day limit or 3-app limit

**Approaches** (in order of preference):

| Approach | Requires Kernel | Status |
|----------|-----------------|--------|
| CoreTrust bypass via trust cache injection | Yes (PPL bypass) | Research |
| MobileInstallation patch (userspace) | No | Research |
| AMFI disable via kernel exploit | Yes | Research |
| TrollStore-style install assertion | Yes (CoreTrust) | Reference |
| Backup-based installation (CVE-2026-145459) | Maybe | Research |

### 2. Runtime Module
**Goal**: Launch installed apps without signature validation

**Approaches**:
- DYLD_INSERT_LIBRARIES hook to bypass AMFI checks in target process
- dyld shared cache patching (requires kernel)
- AMFI policy relaxation via kernel

### 3. Persistence Module
**Goal**: Survive reboot without computer

**Approaches**:
- LaunchDaemon/LaunchAgent (requires root or kernel for /Library/LaunchDaemons)
- User LaunchAgent (~Library/LaunchAgents) — survives user login, not reboot
- Kernel exploit persistence (modify boot args, trust cache)

### 4. TrustCache Manager (Optional)
**Goal**: Manage dynamic trust cache for installed apps

**Implementation**: If kernel exploit allows trust cache modification, maintain per-app CDHash entries.

---

## Exploit Chain Architecture

### Primary Chain (Kernel Exploit Path)

```
┌─────────────┐    ┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│   hotd0g    │───►│  Kernel     │───►│   PAC       │───►│   PPL       │
│  (Sandbox   │    │  RCE (SPTM  │    │  Bypass     │    │  Bypass     │
│   Escape)   │    │   REMAP_    │    │  (A15 Keys) │    │  (amfid/    │
│             │    │   REGION_   │    │             │    │   trustd)   │
│             │    │   RNX)      │    │             │    │             │
└─────────────┘    └──────┬──────┘    └──────┬──────┘    └──────┬──────┘
                         │                    │                    │
                         ▼                    ▼                    ▼
                  ┌─────────────────────────────────────────────────────┐
                  │              CORETRUST BYPASS                        │
                  │  • Trust cache injection   OR   • Install assertion  │
                  └─────────────────────────────────────────────────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │   NOBREAK INSTALLED │
                         └─────────────────────┘
```

### Fallback Chain (Userspace Only)

```
┌─────────────┐    ┌──────────────────┐    ┌──────────────────┐
│   hotd0g    │───►│  MobileBackup    │───►│  CoreTrust/AMFI  │
│  (Sandbox   │    │  CVE-2026-145459 │    │  Logic Flaw      │
│   Escape)   │    │  (SQLite RCE)    │    │  (Userspace)     │
└─────────────┘    └──────────────────┘    └──────────────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │   LIMITED INSTALL   │
                         │  (May need kernel   │
                         │   for full persist) │
                         └─────────────────────┘
```

---

## Platform Support Matrix

| Component | iPhone 7 (A10) | iPhone 11 (A13) | iPhone 13 Pro (A15) |
|-----------|----------------|-----------------|---------------------|
| checkm8 | ✅ | ❌ | ❌ |
| hotd0g | Untested | Untested | ✅ Validated |
| SPTM REMAP_REGION_RNX | N/A (no SPTM) | Research | ✅ Target |
| PAC Bypass | Standard keys | Standard keys | A15 keys needed |
| Kernel N-day (27.4 diff) | If same kernel | If same kernel | ✅ Primary |
| MobileBackup CVE | If same version | If same version | ✅ Target |

---

## Build & Deployment Pipeline

### Linux (Primary)
```
Source Code (src/)
    │
    ▼
xtool-beta build (ARM64/ARM64e)
    │
    ▼
Codesign (Apple Developer free cert)
    │
    ▼
IPA Package
    │
    ▼
Sideload (SideStore/LiveContainer/AltStore)
    │
    ▼
Device Test (iPhone 13 Pro)
```

### Windows (Secondary)
- Sideloading tools (Sideloadly, AltStore)
- Certificate management
- No compilation (binaries built on Linux)

---

## Security Considerations

### Threat Model
- **Adversary**: Malicious IPA, compromised supply chain
- **Assets**: User data, device integrity, Apple services access
- **Trust Boundary**: Nobreak daemon runs with elevated privileges (post-exploit)

### Mitigations
1. **Minimal TCB**: Core daemon < 50KB, minimal attack surface
2. **No Network**: No remote attack surface
3. **Signature Verification**: Only install user-approved IPAs
4. **Audit Trail**: Log all installations/launches
5. **Reversibility**: Clean uninstall restores stock state

---

## Development Roadmap

### Phase 1: Research Completion (Current)
- [x] hotd0g on-device observation (container/Media access; not a full sandbox escape)
- [x] SPTM analysis
- [x] TXM analysis
- [x] Kernel 27.3/27.3.1 diff
- [ ] SPTM REMAP_REGION_RNX function disassembly
- [ ] TXM QA automation path analysis
- [x] MobileBackup CVE-2026-145459 binary diff + SQLite lab proof (no exploit yet)

### Phase 2: Exploit Development
- [ ] SPTM bypass PoC (if logic flaw found)
- [ ] PAC bypass for A15
- [ ] PPL bypass (amfid/trustd)
- [ ] Kernel N-day from 27.4 beta

### Phase 3: Nobreak Implementation
- [ ] Core daemon (signer/injector/persist)
- [ ] Trust cache manager
- [ ] Installer UI (iOS app)
- [ ] Manager UI (iOS app)

### Phase 4: Testing & Hardening
- [ ] Multi-device testing (iPhone 11, 7)
- [ ] Persistence validation (reboot tests)
- [ ] App compatibility testing
- [ ] Security audit

### Phase 5: Release Preparation
- [ ] Documentation complete
- [ ] Build pipeline automated
- [ ] License compliance verified
- [ ] Security policy published

---

## References

- [TrollStore Architecture](https://github.com/opa334/TrollStore)
- [Apple Platform Security](https://support.apple.com/guide/security/)
- [iOS Kernel Exploitation](https://github.com/bazad/awesome-ios-security)
- [SPTM Research](https://github.com/argp/iOS-15-SPTM)
- [PAC Bypass Techniques](https://github.com/chipsec/chipsec)
