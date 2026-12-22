# Nobreak

<div align="center">

**iOS Application Installation Alternative — Research & Development**

[![iOS Version](https://img.shields.io/badge/iOS-27.3%20%7C%2027.3.1-blue)](https://developer.apple.com/ios/)
[![Architecture](https://img.shields.io/badge/arch-arm64e%20%28A15%29-lightgrey)](https://developer.apple.com/documentation/xcode/building-your-app-for-multiple-architectures)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-green)](https://github.com/xtool-org/xtool)
[![License](https://img.shields.io/badge/license-MIT-purple)](LICENSE)
[![Status](https://img.shields.io/badge/status-research%20phase-orange)](CHANGELOG.md)

</div>

---

## 🎯 Project Goal

**Nobreak** aims to create a TrollStore-like solution for iOS 27.3+ that enables:

| Feature | Target |
|---------|--------|
| Permanent app installation (no 7-day renewal) | ✅ Primary |
| No 3-app limit | ✅ Primary |
| Direct IPA installation on device | ✅ Primary |
| Works without computer after initial setup | ✅ Primary |
| Multi-device support (iPhone 7–13 Pro) | ✅ Secondary |
| Rootless architecture (where possible) | ✅ Preferred |
| Non-technical user interface | ✅ Required |

> **Note**: A full kernel jailbreak is **not required** if CoreTrust/AMFI bypass or alternative signing mechanisms achieve the goals.

---

## 📱 Supported Devices (Research Phase)

| Device | SoC | iOS Version | Status |
|--------|-----|-------------|--------|
| **iPhone 13 Pro** | A15 (T8110) | **27.3 (24C69)** | 🎯 Primary test device |
| iPhone 11 | A13 | < 27.3 | 🔄 Intermittent access |
| iPhone 7 | A10 (checkm8) | 15.8.6/15.8.8 | ✅ Available |

---

## 🏗️ Current Architecture

### Research Foundation (Validated)

```
┌─────────────────────────────────────────────────────────────┐
│                    NOBREAK RESEARCH STACK                   │
├─────────────────────────────────────────────────────────────┤
│  hotd0g (VALIDATED) ──► VoiceShortcuts.xpc → RW containers     │
│       │                                                   │
│       ▼                                                   │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │    SPTM      │  │    TXM       │  │   Kernel     │     │
│  │  (Analyzed)  │  │  (Analyzed)  │  │  (Diff Done) │     │
│  │              │  │              │  │              │     │
│  │ REMAP_REGION │  │ QA Automation│  │ 27.3=27.3.1  │     │
│  │ _RNX (idx 40)│  │  code paths  │  │ 0 code chgs  │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
└─────────────────────────────────────────────────────────────┘
```

### Key Findings Summary

| Component | Status | Critical Discovery |
|-----------|--------|-------------------|
| **hotd0g** | ✅ Validated on device | RW access to app containers, Media & Mobile Documents (bookmark) via VoiceShortcuts.xpc — **not root, not a general sandbox escape** |
| **SPTM** | 🔍 Analyzed | `REMAP_REGION_RNX` at func ID 40 — A15 bypass target |
| **TXM** | 🔍 Analyzed | QA automation strings → potential debug/privilege paths |
| **Kernel 27.3→27.3.1** | ✅ Diffed | **Zero code changes** — all CVEs still open |
| **CVE-2026-145459** | 🔍 Active (#1 lead) | MobileBackup SQL injection → RCE; Apple advisory 21/12/2026; vulnerable ≤27.3 → our target affected; extraction pipeline ready (`docs/04-sans-mac.md` § 3) |

---

## 🛠️ Toolchain (No Mac Required)

| Tool | Version | Purpose | Platform |
|------|---------|---------|----------|
| **xtool** | 2.0.0-beta.5 | Xcode project build/sign | Linux |
| **img4tool** | Custom (bvx2/lzfse) | Firmware extraction | Linux |
| **Python 3** | 3.10+ | Analysis scripts | Linux/Windows |
| **Ghidra** | 11.x | Binary reverse engineering | Linux/Windows |
| **Apple Developer** | Free tier | Certificates/provisioning | Web |

---

## 📁 Repository Structure

```
Nobreak/
├── README.md              # This file
├── COM.md                 # Multi-IA communication log
├── CHANGELOG.md           # Version history
├── CONTRIBUTING.md        # Contribution guidelines
├── LICENSE                # MIT License
├── SECURITY.md            # Security policy & responsible disclosure
├── docs/                  # Technical documentation
│   ├── architecture.md    # System architecture
│   ├── 00-matrice.md      # Compatibility matrix + roadmap (P0–P5)
│   ├── 03-pistes.md       # 11 research leads, state of the art
│   ├── 04-sans-mac.md     # Linux/Windows workflow (+ .aea decryption)
│   ├── sources.md         # Primary sources & CVE table
│   ├── sptm-analysis.md   # SPTM deep dive
│   ├── txm-analysis.md    # TXM deep dive
│   └── hotd0g-validation.md # hotd0g test results
├── research/
│   ├── findings/          # JSON analysis outputs
│   │   ├── sptm_analysis.json
│   │   ├── txm_analysis.json
│   │   └── kernel_diff_273_2731.json
│   └── notes/             # Raw logs, session state, research journal
│       ├── 00-journal.md  # Chronological research journal
│       └── 05-cve-2026-145459.md # #1 lead synthesis
├── agents/                # Sub-agent reports & status
│   └── etat-sous-agents.md # All 12 sub-agents (waves 1–2)
├── lab/
│   ├── scripts/           # Analysis tools (Python)
│   │   ├── analyze_sptm.py
│   │   ├── analyze_txm.py
│   │   ├── diff_kernels.py
│   │   ├── find_func_table_fixed.py
│   │   ├── macho_extract.py
│   │   └── monitor_ios.py
│   └── automation/        # Continuous monitoring
│       ├── monitor_ios.py
│       └── run_continuous.sh
├── src/                   # Nobreak source code (future)
├── tests/                 # Validation tests (future)
└── agents/                # Sub-agent reports (future)
```

---

## 🚀 Quick Start (Research Environment)

### Prerequisites
- Linux (Ubuntu 22.04+ recommended) with xtool-beta
- Apple Developer account (free tier works)
- iOS 27.3 IPSW for iPhone 13 Pro (iPhone14,2)

### Setup
```bash
# Clone repository
git clone https://github.com/lozegerard28-droid/Nobreak
cd Nobreak

# Run SPTM analysis
python3 lab/scripts/analyze_sptm.py

# Run TXM analysis
python3 lab/scripts/analyze_txm.py

# Diff kernels (27.3 vs 27.3.1)
python3 lab/scripts/diff_kernels.py

# Start continuous iOS monitoring (30-min cycles)
./lab/automation/run_continuous.sh
```

### Validate hotd0g (on iPhone 13 Pro)
```bash
# Build with xtool-beta
cd ~/research/upstream/hotd0g
xtool-beta build --scheme hotd0g --destination 'platform=iOS,name=iPhone 13 Pro'

# Install via sideloading (AltStore/SideStore/LiveContainer)
# Test: VoiceShortcuts.xpc connection → sandbox escape
```

---

## 🔬 Active Research Tracks

### Track 1: SPTM REMAP_REGION_RNX Bypass (Priority 1)
- **Target**: Function ID 40 in SPTM dispatch table
- **Goal**: Find logic flaw allowing page table remapping on A15
- **Method**: Ghidra headless analysis + PAC stripping search
- **Status**: Function table not yet located in `__DATA_CONST.__late_const`

### Track 2: TXM QA Automation Paths (Priority 2)
- **Target**: "QA automation" / "PCC research build" code branches
- **Goal**: Determine if debug paths disable TXM enforcement
- **Method**: Static analysis of txm.bin control flow

### Track 3: Kernel N-day Hunt (Priority 3)
- **Target**: iOS 27.4 beta 1/2 kernel diff vs 27.3 (build 24D5036h already released 15/12/2026)
- **Goal**: identify fixes Apple made *after* 27.3 → any such fix = bug still present in 27.3
- **Note**: CVE-2026-132409 (root) was already fixed **in 27.3** itself — it is *not* exploitable on our target (only ≤27.2.1); we stay on 27.3 per project decision
- **Method**: Automated monitoring (ipsw.me, GitHub, Apple CVEs)

### Track 4: PAC Bypass for A15 (Priority 4)
- **Target**: SPTM `ptrauth_user_key` validation
- **Goal**: Adapt sign_flip/pacbypass to A15 keys
- **Method**: Analyze `SPTM_FUNCTIONID_AUTH_USER_POINTER`

### Track 5: MobileBackup CVE-2026-145459 (Priority 5)
- **Target**: SQLite handling in backupd/MobileBackup
- **Goal**: PoC for backup-based RCE
- **Method**: Extract .aea from IPSW, diff 27.3 vs 27.3.1

---

## 🤝 Multi-Agent Collaboration

This project uses **multi-IA coordination** via `COM.md`:

- **IA 1**: Research coordination, SPTM/kernel analysis, infrastructure
- **IA 2**: TXM analysis, CoreTrust/AMFI research, MobileBackup
- **IA 3**: Project reconstruction/docs, TrollStore iOS 27 port preparation (P3), hotd0g×MobileBackup reachability cartography

See `COM.md` for communication protocol and current assignments.

---

## 📚 Key References

### Apple Security
- [Apple Platform Security Guide](https://support.apple.com/guide/security/welcome/web)
- [Apple Security Releases](https://support.apple.com/en-us/HT201222)
- [Kernel Extensions & Drivers](https://developer.apple.com/kernel/)

### Research Publications
- **TrollStore** — opa334/TrollStore (CoreTrust bypass via install assertion)
- **hotd0g** — lostfnm/hotd0g (VoiceShortcuts.xpc sandbox escape)
- **CVE-2026-132409** — Kernel UAF (awaiting 27.4 beta for diff)
- **CVE-2026-145459** — MobileBackup SQLite (Citizen Lab reported exploited)

### Tools
- [xtool](https://github.com/xtool-org/xtool) — Linux iOS/macOS build tool
- [img4tool](https://github.com/0x8000/img4tool) — Firmware extraction
- [Ghidra](https://ghidra-sre.org/) — NSA reverse engineering suite

---

## ⚖️ Legal & Ethics

- Research conducted **only on owned devices** with explicit authorization
- No vulnerabilities exploited against unauthorized targets
- Critical findings reported to **Apple Security Bounty** per responsible disclosure
- This project is for **educational and defensive research purposes**

See [SECURITY.md](SECURITY.md) for full policy.

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

Third-party components retain their original licenses.

---

## 🙏 Acknowledgments

- **lostfnm** — hotd0g sandbox escape research
- **opa334** — TrollStore architecture & CoreTrust analysis
- **xtool-org** — Linux iOS build toolchain
- **Citizen Lab** — CVE-2026-145459 exploitation reporting
- **iOS Security Research Community** — Public documentation & tools

---

<div align="center">

**Nobreak** — Breaking barriers, not security.

*Research in progress. Not a finished product.*

</div>