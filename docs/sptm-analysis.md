# SPTM Analysis — iOS 27.3 (24C69)

> **Verification status (2026-12-22, IA 1).** Preliminary static notes from the initial research
> transfer. They list strings, sections and hypotheses; they do **not** establish a vulnerability.
> The function-ID dispatch table has not been located. Read "target" / "bypass" wording as a
> research lead only; see `docs/state-of-play.md`.

> **Mise à jour (2026-12-22, sous-agent `sptm-remap`).** La table de dispatch a été localisée :
> trois tables de 64 entrées à 0x1e260 / 0x1e860 / 0x1ee60 ; `REMAP_REGION_RNX` = slot **51** de
> la table A, handler `0xfffffff0270b29ec`. Les mentions « index 40 », « table non trouvée » et
> « dispatch à 0x152cc » ci-dessous sont remplacées par `agents/sptm-remap/RAPPORT.md`. Aucune
> vulnérabilité n'est démontrée.

## Overview

**SPTM** (Secure Page Table Monitor) is the Apple Silicon memory protection component that manages page table mappings and enforces memory isolation. On A15 (iPhone 13 Pro), SPTM runs at EL2 and controls stage-2 translation for the kernel.

**Binary**: `sptm.macho` (1,212,448 bytes, Mach-O arm64e)  
**SHA256** (decompressed, 27.3): `758c27318a7c330b6d214a0727dbee8f0dad6a69f3459414c042f249453daea1`  
**SHA256** (`sptm.t8110.release.im4p`, 27.3): `8e5b5c45769ad1ab7efb5586d7f8f986bc35e3d6c4c18f689b2c5db81510daf5` (identical in 27.3.1)  
**Extracted from**: iOS 27.3 (24C69) kernelcache fileset (`lab/scripts/fileset_extract.py`)

---

## Key Findings

### 1. REMAP_REGION_RNX — Primary Target

| Property | Value |
|----------|-------|
| **Function ID** | 40 (SPTM_FUNCTIONID_REMAP_REGION_RNX) |
| **String Location** | 0x11ee0 (in function ID table), 0x29d5 (debug string) |
| **Significance** | Name of a page-table remapping operation; research lead only — handler not located, no flaw shown |

**Context**: `sptm_remap_region_rnx`, `sptm_prepare_region_for_remapping` and `SPTM_FUNCTIONID_REMAP_REGION_RNX` are present in SPTM 27.3 and absent from 27.2.1 (`strings`, checked 2026-12-22). The meaning of RNX is not established (guess: Read/No-eXecute). No caller, check or weakness has been identified.

**Function ID names** (41 names, index 0-40, as recorded by the initial analysis; ordering not confirmed against a dispatch table):
```
0:  LOCKDOWN
1:  RETYPE
2:  MAP_PAGE
3:  MAP_TABLE
4:  UNMAP_TABLE
5:  UPDATE_REGION
6:  UPDATE_DISJOINT
7:  UNMAP_REGION
8:  UNMAP_DISJOINT
9:  CONFIGURE_SHAREDREGION
10: NEST_REGION
11: UNNEST_REGION
12: CONFIGURE_ROOT
13: SWITCH_ROOT
14: REGISTER_CPU
15: FIXUPS_COMPLETE
16: SIGN_USER_POINTER
17: AUTH_USER_POINTER
18: REGISTER_EXC_RETURN
19: CPU_ID
20: SLIDE_REGION
21: UPDATE_DISJOINT_MULTIPAGE
22: GUEST_VA_TO_IPA
23: GUEST_STAGE1_TLBOP
24: GUEST_STAGE2_TLBOP
25: GUEST_DISPATCH
26: GUEST_EXIT
27: HIB_BEGIN
28: HIB_VERIFY_HASH_NON_WIRED
29: HIB_FINALIZE_NON_WIRED
30: IOFILTER_PROTECTED_WRITE
31: SET_SHARED_REGION
32: BATCH_SIGN_USER_POINTER
33: SURT_ALLOC
34: SURT_FREE
35: CONDEMN_LEAF_TABLE
36: UNCONDEMN_LEAF_TABLE
37: SPTM_SERIAL_PUTC
38: SPTM_SERIAL_DISABLE
39: OUTPUT_AREA
40: REMAP_REGION_RNX  ← TARGET
```

### 2. PAC (Pointer Authentication) Integration

| Component | Location | Notes |
|-----------|----------|-------|
| `__auth_ptr` section | 0x4f0 | PAC-authenticated pointers |
| auth_rebase_key error | 0x282c | "unsupported auth_rebase key %d" |
| ptrauth_user_key validation | 0x15870 | `validate_sptm_ptrauth_user_key` |
| AUTH_USER_POINTER function | 0x11bd0 | SPTM_FUNCTIONID_AUTH_USER_POINTER (index 17) |

**Implication**: SPTM uses PAC for function pointer protection. Any bypass must either:
- Find PAC key leak
- Use PAC bypass (sign_flip style) adapted to A15
- Find logic flaw not requiring pointer forgery

### 3. UAT (User Address Translation) Endpoints

SPTM exposes UAT endpoints for page table operations:

| Endpoint | Purpose |
|----------|---------|
| SPTM_UAT_ENDPOINT_INIT_STATE | Initialize UAT state |
| SPTM_UAT_ENDPOINT_DESTROY_STATE | Cleanup UAT state |
| SPTM_UAT_ENDPOINT_MAP_TABLE | Map page table |
| SPTM_UAT_ENDPOINT_UNMAP_TABLE | Unmap page table |
| SPTM_UAT_ENDPOINT_MAP_BEGIN | Begin mapping operation |
| SPTM_UAT_ENDPOINT_MAP_CONTINUE | Continue mapping |
| SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_BEGIN | Prepare firmware unmap |
| SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_CONTINUE | Continue firmware unmap |
| SPTM_UAT_ENDPOINT_UNMAP_BEGIN | Begin unmap |
| SPTM_UAT_ENDPOINT_UNMAP_CONTINUE | Continue unmap |
| SPTM_UAT_ENDPOINT_SET_CTX_ID | Set context ID |
| SPTM_UAT_ENDPOINT_REMOVE_CTX_ID | Remove context ID |
| SPTM_UAT_ENDPOINT_GET_INFO | Get UAT info |
| SPTM_UAT_ENDPOINT_REVOKE_SAPT_MULTIPAGE | Revoke SAPT multipage |

### 4. Violation Strings (Error Conditions)

```
VIOLATION_UAT_INVALID_ROOT_TABLE
VIOLATION_UAT_ILLEGAL_FW_TABLE
VIOLATION_UAT_ILLEGAL_PAGE_TABLE
VIOLATION_UAT_SAPT_REVOKE_PAGE_WAS_PERM_NA
VIOLATION_AUTH_ILLEGAL_KEY
VIOLATION_NVME_ILLEGAL_ANS_SHA_PACKED_WRITES_CONFIG
VIOLATION_SART_NO_SPACE
```

These indicate strict validation of page table hierarchy.

### 5. Boot & Hibernation Strings

```
[SPTM] Synchronous exception taken while SP0 selected
[SPTM Dispatch] Synchronous exception taken while SP1 selected
[SPTM] Synchronous exception taken from guest before XNU bootstrap
[SK BOOTSTRAP PANIC]
[SK HIB PANIC] SK panic during SPTM hibernation hook
[PANIC DURING BOOTSTRAP]
uat_bootstrap_parse_dt
```

---

## Dispatch Mechanism Analysis

### Function Dispatch Pattern

The SPTM dispatch function uses a **function pointer table** indexed by function ID:

```assembly
; Dispatch function at ~0x152cc (file offset)
; x26 = function ID (0-40)
; x29 = frame pointer = table base address
ldr  x3, [x29, x26, lsl #3]   ; Load function pointer from table[ID]
cbz  x3, error_handler        ; Check null
blr  x3                       ; Call function
```

### Table Location Search

**Status**: Table NOT found in `__DATA_CONST.__late_const` (largest data section)

**Search Results**:
- No 41-entry table with valid function prologues (0xa9bf7bfd) in `__DATA_CONST.__late_const`
- PAC-stripped search in all DATA sections: no valid table found
- Table may be:
  1. Built at runtime on stack
  2. PAC-authenticated pointers requiring key
  3. 32-bit relative offsets instead of 64-bit absolute
  4. In a section not yet analyzed

**Next Steps**:
1. Ghidra headless analysis of full control flow
2. Trace x29 initialization in dispatch function prologue
3. Search for table construction code (movz/movk sequences building pointers)
4. Analyze PAC key derivation for SPTM

---

## A15-Specific Considerations

| Feature | A14 and earlier | A15 (iPhone 13 Pro) |
|---------|-----------------|---------------------|
| SPTM enforcement | Present | **Stricter** |
| PAC keys | Standard | **New key derivation** |
| REMAP_REGION_RNX | Available | **Primary bypass target** |
| checkm8 | Available (A11-) | **NOT available** |

A15 has no checkm8. No SPTM bypass is publicly known for iOS 27.3; `REMAP_REGION_RNX` is one research lead, not a demonstrated bypass.

---

## Related Files

| File | Description |
|------|-------------|
| `research/findings/sptm_analysis.json` | Structured analysis output |
| `research/notes/sptm_analysis.log` | Full analysis log |
| `lab/scripts/find_func_table_fixed.py` | Function table search script |
| `lab/scripts/analyze_remap.py` | REMAP_REGION_RNX focused analysis |
| `lab/scripts/deep_analyze_sptm.py` | Comprehensive SPTM analysis |

---

## References

- [Apple Platform Security: SPTM](https://support.apple.com/guide/security/secure-page-table-monitor-sp5c7d7e8c/web)
- opa334, POC 2026 slides "iOS Jailbreaking: From P(PL)ast to PreS(PTM)ent" (link in `research/notes/sources.md`)
- Sources and third-party references: `research/notes/sources.md`, `docs/third-party.md`
