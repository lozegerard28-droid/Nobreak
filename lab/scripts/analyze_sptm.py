#!/usr/bin/env python3
"""
SPTM Analysis for iOS 27.3 (A15)
Searches for REMAP_REGION_RNX, SPTM entry points, PAC keys, etc.
"""

import struct
import mmap
import sys
from pathlib import Path

# Add lab directory to path for config import
sys.path.insert(0, str(Path(__file__).parent.parent))
from config import SPTM_BIN, FINDINGS_DIR

def find_patterns(data: bytes, patterns: dict) -> dict:
    """Find byte patterns in binary."""
    results = {}
    for name, pattern in patterns.items():
        positions = []
        pos = data.find(pattern)
        while pos != -1:
            positions.append(pos)
            pos = data.find(pattern, pos + 1)
        results[name] = positions
    return results

def find_strings(data: bytes, min_len: int = 4) -> list:
    """Extract ASCII strings."""
    strings = []
    current = []
    for i, b in enumerate(data):
        if 32 <= b <= 126:
            current.append(chr(b))
        else:
            if len(current) >= min_len:
                strings.append((''.join(current), i - len(current)))
            current = []
    return strings

def analyze_macho_header(data: bytes) -> dict:
    """Parse Mach-O header."""
    if len(data) < 4:
        return {}
    
    magic = struct.unpack('<I', data[:4])[0]
    is_64 = magic in (0xfeedfacf, 0xcffaedfe)  # MH_MAGIC_64, MH_CIGAM_64
    
    if not is_64:
        return {'error': 'Not 64-bit Mach-O'}
    
    # Parse header
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack('<IIIIII', data[4:28])
    
    return {
        'magic': hex(magic),
        'cputype': cputype,  # CPU_TYPE_ARM64 = 0x0100000c
        'cpusubtype': cpusubtype,
        'filetype': filetype,
        'ncmds': ncmds,
        'sizeofcmds': sizeofcmds,
        'flags': hex(flags)
    }

def find_sptm_functions(data: bytes) -> dict:
    """Search for known SPTM function patterns."""
    # ARM64 function prologue patterns
    patterns = {
        'stp_x29_x30_sp': b'\xfd\x7b\xbf\xa9',  # stp x29, x30, [sp, #-0x10]!
        'sub_sp_sp': b'\xff\x03\x00\xd1',       # sub sp, sp, #0x10
        'pacibsp': b'\x9f\x0b\x01\xd5',         # pacibsp
        'autibsp': b'\xdf\x0b\x01\xd5',         # autibsp
        'bl_': b'\x94\x00\x00\x00',             # bl (any)
        'adrp_': b'\x90\x00\x00\x00',           # adrp (any)
        'ldr_x0_': b'\xf8\x00\x00\x58',         # ldr x0, [any]
    }
    
    return find_patterns(data, patterns)

def search_sptm_strings(data: bytes) -> list:
    """Search for SPTM-related strings."""
    keywords = [
        'SPTM', 'sptm', 'remap', 'REMAP', 'RNX', 'rnx',
        'pac', 'PAC', 'pointer', 'authentication',
        'page', 'table', 'monitor', 'secure',
        'txm', 'TXM', 'amcc', 'AMCC',
        'kernel', 'kalloc', 'zone', 'vm_',
        'pmap', 'pmap_enter', 'pmap_remove',
        'cs_', 'code_sign', 'amfi', 'AMFI',
        'platform', 'entitlement', 'sandbox',
        'boot', 'early', 'init', 'startup'
    ]
    
    strings = find_strings(data, min_len=3)
    matches = []
    for s, pos in strings:
        for kw in keywords:
            if kw.lower() in s.lower():
                matches.append((s, pos, kw))
                break
    return matches

def main():
    sptm_path = SPTM_BIN
    
    print(f"🔍 Analyzing SPTM: {sptm_path}")
    print(f"   Size: {sptm_path.stat().st_size} bytes")
    
    with open(sptm_path, 'rb') as f:
        data = f.read()
    
    # Mach-O header
    header = analyze_macho_header(data)
    print(f"\n📋 Mach-O Header:")
    for k, v in header.items():
        print(f"   {k}: {v}")
    
    # Function patterns
    func_patterns = find_sptm_functions(data)
    print(f"\n🔧 Function Patterns:")
    for name, positions in func_patterns.items():
        if positions:
            print(f"   {name}: {len(positions)} occurrences")
            for pos in positions[:5]:
                print(f"      0x{pos:x}: {data[pos:pos+16].hex()}")
        else:
            print(f"   {name}: NOT FOUND")
    
    # SPTM strings
    print(f"\n📝 SPTM-related strings:")
    sptm_strings = search_sptm_strings(data)
    for s, pos, kw in sptm_strings[:50]:
        print(f"   0x{pos:x}: '{s}' (matched: {kw})")
    
    if len(sptm_strings) > 50:
        print(f"   ... and {len(sptm_strings) - 50} more")
    
    # Search for REMAP_REGION_RNX specifically
    print(f"\n🎯 Searching for REMAP_REGION_RNX:")
    remap_positions = []
    for variant in [b'REMAP_REGION_RNX', b'remap_region_rnx', b'RemapRegionRnx', b'remapregionrnx']:
        pos = data.find(variant)
        while pos != -1:
            remap_positions.append((pos, variant))
            pos = data.find(variant, pos + 1)
    
    if remap_positions:
        for pos, variant in remap_positions:
            print(f"   FOUND at 0x{pos:x}: {variant}")
            print(f"   Context: {data[max(0,pos-32):pos+64].hex()}")
    else:
        print(f"   NOT FOUND in plain text")
    
    # Search for PAC-related
    print(f"\n🔐 PAC-related patterns:")
    pac_strings = [s for s in find_strings(data) if 'pac' in s[0].lower() or 'auth' in s[0].lower()]
    for s, pos in pac_strings[:20]:
        print(f"   0x{pos:x}: '{s}'")
    
    # Save raw findings
    findings = {
        'header': header,
        'func_patterns': {k: len(v) for k, v in func_patterns.items()},
        'sptm_string_count': len(sptm_strings),
        'remap_found': len(remap_positions) > 0,
        'pac_string_count': len(pac_strings)
    }
    
    import json
    with open('/home/martin/Jailbreak_13Pro/findings/sptm_analysis.json', 'w') as f:
        json.dump(findings, f, indent=2)
    
    print(f"\n💾 Findings saved to findings/sptm_analysis.json")

if __name__ == '__main__':
    main()