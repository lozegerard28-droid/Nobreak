# TXM Analysis — iOS 27.3 (24C69)

> **Verification status (2026-12-27).** Control-flow analysis done 27/12 in
> `agents/sptm-txm-runtime-273/RAPPORT.md` §5 (supersedes the 22/12 string-level
> header): QA getter `0x1703a88c` ← secure-init only; decideur `0x17033a6c`
> with `policy+0x2ce` force byte (no writer found in TXM/KC/SPTM);
> mode from device-tree (`PlatformCode-Strict`→8, darwinos==6→7, else
> model); writable-debug needs devmode **and** the debugger entitlement.
> TXM is byte-identical in 27.3 and 27.3.1. See `docs/state-of-play.md`.

## Overview

**TXM** (Trusted Execution Monitor) is Apple's kernel-level policy enforcement component that works with AMFI (Apple Mobile File Integrity) to enforce code signing, entitlements, and platform policies.

**Binary**: `txm.macho` (557,088 bytes, Mach-O arm64e)  
**SHA256** (decompressed, 27.3): `73b6f9667d87b9519964144fa2e05bae633af6923b49160762e5c9a78ce5e7d6`  
**SHA256** (`txm.iphoneos.release.im4p`, 27.3): `aca5398131ac5da05170450c62a83511b26cfcb98ba29a6236162e9ad03b01f5` (identical in 27.3.1)  
**Extracted from**: iOS 27.3 (24C69) kernelcache fileset (`lab/scripts/fileset_extract.py`)

---

## Key Findings

### 1. QA Automation & PCC research-build strings — observation (not a demonstrated path)

| String | Offset | Significance |
|--------|--------|--------------|
| `developer mode enabled due to QA automation` | Found | Suggests special debug mode for automated testing |
| `developer mode enabled due to PCC research build` | Found | **Private Cloud Compute** research configuration |
| `developer mode disabled due to PCC release build` | Found | Production PCC build disables debug mode |

**Checked with `strings` (2026-12-22)**: `developer mode enabled due to QA automation`, `developer mode enabled due to PCC research build`, `/chosen/manifest-properties`, `unable to find QA automation property in /chosen/manifest-properties` and `system manifest is configured with QA automation` are present in TXM 27.3; the QA/PCC strings are absent from 27.2.1.

**Hypothesis (unverified)**: these strings suggest a developer-mode decision driven by a device-tree property. Whether such a path can be activated on a production device, and what it changes, is unknown. No control-flow analysis has been done. Do not treat this as a finding.

### 2. AMFI Integration

| String | Offset | Notes |
|--------|--------|-------|
| `com.apple.amfid` | 0x1257 | AMFI daemon communication |
| `com.apple.private.amfi.can-load-cdhash` | 0x1431 | Private entitlement for CDHash loading |
| `unable to accelerate/decelerate entitlements` | Found | Entitlement manipulation logic present |

### 3. Platform Policies

| Policy | Description |
|--------|-------------|
| `PlatformCode-Strict` | Strict platform code enforcement |
| `security-mode-change-enable` | Security mode transition control |
| `platform code only policy` | Platform-only code restriction |
| `research configuration` | Research build configuration |
| `extended research configuration` | Extended research features |

### 4. Debug Mapping Restrictions

| String | Implication |
|--------|-------------|
| `disallowed executable debug mapping` | TXM blocks executable debug mappings |
| `disallowed writable debug mapping due to developer mode` | Developer mode affects writable debug mappings |
| `disallowed writable debug mapping due to address space` | Address space restrictions on debug mappings |
| `com.apple.private.cs.debugger` | Debugger entitlement handling |

### 5. TXM Runtime Functions

| Function | Offset | Purpose |
|----------|--------|---------|
| `_txm_runtime_log` | 0x4d26 | Internal logging |
| `TXM [Log]:` prefix | Found | Structured logging |
| `TXM [Panic]:` prefix | Found | Panic reporting |

### 6. Secure Channel

| String | Notes |
|--------|-------|
| `secure channel not supported on this platform` | Secure channel feature gated |
| `attempted to initialize secure channel again` | Initialization guard |

---

## Architecture Context

```
┌─────────────────────────────────────────────────────────────────┐
│                      iOS 27.3 SECURITY STACK                    │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Userspace                                                      │
│  ├── Apps (signed, sandboxed)                                   │
│  ├── amfid (AMFI daemon) ◄──────────────────────────────────┐  │
│  └── MobileInstallation                                         │  │
│                                                                 │  │
│  Kernel                                                         │  │
│  ├── AMFI (Apple Mobile File Integrity) ◄───────────────────┐  │  │
│  │   ├── Code signing verification                             │  │  │
│  │   ├── Entitlement validation                                │  │  │
│  │   └── Trust cache management                               │  │  │
│  │                                                            │  │  │
│  ├── TXM (Trusted Execution Monitor) ◄────────────────────┐  │  │  │
│  │   ├── Platform policy enforcement                        │  │  │  │
│  │   ├── Type enforcement                                   │  │  │  │
│  │   ├── QA automation paths  ← TARGET                      │  │  │  │
│  │   ├── PCC research build paths  ← TARGET                 │  │  │  │
│  │   └── Debug mapping control                              │  │  │  │
│  │                                                            │  │  │  │
│  ├── SPTM (Secure Page Table Monitor)                        │  │  │
│  │   └── Page table protection (EL2)                        │  │  │
│  │                                                            │  │  │
│  └── CoreTrust kext / trustd, amfid                       │  │  │
│                                                                 │  │
└─────────────────────────────────────────────────────────────────┘
```

---

## Attack Surface Analysis

### QA Automation Path

**Hypothesis**: The "QA automation" string suggests a device state or boot argument that enables relaxed TXM enforcement for automated testing.

**Investigation Needed**:
1. Find the code path that checks for "QA automation"
2. Determine trigger mechanism (boot arg? device state? environment variable?)
3. Analyze what checks are bypassed when enabled
4. Check if accessible from sandbox escape (hotd0g)

### PCC Research Build Path

**Hypothesis**: "PCC research build" refers to Private Cloud Compute internal research builds with additional debug capabilities.

**Investigation Needed**:
1. Locate the PCC research build detection code
2. Analyze differences between research vs release PCC builds
3. Check if any PCC-related entitlements or flags are checkable
4. Determine if PCC code paths exist in production iOS

### Debug Mapping Control

**Current State**: TXM explicitly blocks:
- Executable debug mappings
- Writable debug mappings (when developer mode active)
- Writable debug mappings (due to address space)

**Potential Bypass**: If QA automation or PCC research paths relax these restrictions, could allow:
- JIT mapping for unsigned code
- Debugging of platform binaries
- Memory introspection for exploit development

---

## 27.3 vs 27.3.1 Diff

**Status**: TXM binaries are **identical** between iOS 27.3 (24C69) and 27.3.1 (24C101)

```json
{
  "txm_27.3_size": 557088,
  "txm_27.3.1_size": 557088,
  "byte_differences": 0,
  "conclusion": "No TXM changes in 27.3.1"
}
```

**Implication**: All TXM attack surface present in 27.3 remains in 27.3.1.

---

## Related Files

| File | Description |
|------|-------------|
| `research/findings/txm_analysis.json` | Structured analysis output |
| `research/notes/txm_analysis.log` | Full analysis log |
| `lab/scripts/analyze_txm.py` | TXM analysis script |
| `lab/scripts/disassemble_sptm.py` | Disassembly utility (shared) |

---

## Next Research Steps

1. **Ghidra analysis** of txm.bin focusing on QA automation code paths
2. **Control flow tracing** from string references to enforcement logic
3. **Boot argument search** for QA/PCC enablement flags
4. **Entitlement analysis** — check if `com.apple.private.amfi.can-load-cdhash` or similar can be obtained
5. **Cross-reference with SPTM** — TXM/SPTM interaction for page table operations

---

## References

- [Apple Platform Security: AMFI & TXM](https://support.apple.com/guide/security/apple-mobile-file-integrity-sec5d7e8c/web)
- TrollStore CoreTrust/AMFI bypass analysis (opa334/TrollStore)
- Private Cloud Compute (PCC) — Apple's confidential computing platform
- iOS 17+ TXM changes (new in iOS 17, evolved in iOS 18/26/27)
