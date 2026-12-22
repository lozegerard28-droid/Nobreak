#!/usr/bin/env python3
"""
TXM Analysis for iOS 27.3 (A15)
Searches for TXM entry points, type validation, PAC integration, etc.
"""

import struct
import json
import sys
from pathlib import Path

# Add lab directory to path for config import
sys.path.insert(0, str(Path(__file__).parent.parent))
from config import TXM_BIN, FINDINGS_DIR

def find_strings(data: bytes, min_len: int = 4) -> list:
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

def find_patterns(data: bytes, patterns: dict) -> dict:
    results = {}
    for name, pattern in patterns.items():
        positions = []
        pos = data.find(pattern)
        while pos != -1:
            positions.append(pos)
            pos = data.find(pattern, pos + 1)
        results[name] = positions
    return results

def analyze_macho_header(data: bytes) -> dict:
    if len(data) < 4:
        return {}
    magic = struct.unpack('<I', data[:4])[0]
    is_64 = magic in (0xfeedfacf, 0xcffaedfe)
    if not is_64:
        return {'error': 'Not 64-bit Mach-O'}
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack('<IIIIII', data[4:28])
    return {
        'magic': hex(magic), 'cputype': cputype, 'cpusubtype': cpusubtype,
        'filetype': filetype, 'ncmds': ncmds, 'sizeofcmds': sizeofcmds, 'flags': hex(flags)
    }

def main():
    txm_path = TXM_BIN
    print(f"🔍 Analyzing TXM: {txm_path}")
    print(f"   Size: {txm_path.stat().st_size} bytes")
    
    with open(txm_path, 'rb') as f:
        data = f.read()
    
    header = analyze_macho_header(data)
    print(f"\n📋 Mach-O Header:")
    for k, v in header.items():
        print(f"   {k}: {v}")
    
    # ARM64 patterns for TXM
    patterns = {
        'stp_x29_x30_sp': b'\xfd\x7b\xbf\xa9',
        'pacibsp': b'\x9f\x0b\x01\xd5',
        'autibsp': b'\xdf\x0b\x01\xd5',
        'pacia': b'\x1f\x00\x00\xd5',  # pacia 1716
        'autia': b'\x1f\x00\x00\xd5',  # autia 1716 (same encoding)
        'blr': b'\xc0\x03\x5f\xd6',    # blr xN
        'br': b'\x00\x02\x1f\xd6',     # br xN
        'adrp': b'\x90\x00\x00\x00',   # adrp
        'ldr_x': b'\xf8\x00\x00\x58',  # ldr xN, [xN]
        'str_x': b'\xf8\x00\x00\xb8',  # str xN, [xN]
    }
    
    func_patterns = find_patterns(data, patterns)
    print(f"\n🔧 ARM64 Patterns:")
    for name, positions in func_patterns.items():
        if positions:
            print(f"   {name}: {len(positions)} occurrences")
    
    # TXM-specific strings
    txm_keywords = [
        'TXM', 'txm', 'type', 'extension', 'monitor',
        'pac', 'PAC', 'pointer', 'auth', 'sign', 'verify',
        'tag', 'granule', ' granule', 'TG', 'tg',
        'memory', 'protect', 'permission', 'fault',
        'esr', 'exception', 'syndrome', 'dfsc',
        'ttbr', 'mair', 'tcr', 'sctlr',
        'stage2', 'stage 2', 'nested',
        'qa', 'QA', 'automation', 'test',
        'boot', 'init', 'startup', 'early',
        'kernel', 'kalloc', 'zone', 'vm_',
        'amfi', 'AMFI', 'platform', 'entitlement',
        'debug', 'panic', 'assert', 'verify',
        'config', 'enable', 'disable', 'bypass'
    ]
    
    strings = find_strings(data)
    matches = []
    for s, pos in strings:
        for kw in txm_keywords:
            if kw.lower() in s.lower():
                matches.append((s, pos, kw))
                break
    
    print(f"\n📝 TXM-related strings ({len(matches)} total):")
    for s, pos, kw in matches[:60]:
        print(f"   0x{pos:x}: '{s}' (matched: {kw})")
    
    # Search for specific TXM functions
    txm_functions = [
        b'txm_', b'Txm', b'TXM_',
        b'type_extension', b'TypeExtension',
        b'txm_init', b'txm_enable', b'txm_disable',
        b'txm_fault', b'txm_verify', b'txm_check',
        b'tag_', b'granule_', b'Granule',
    ]
    
    print(f"\n🎯 TXM Function Search:")
    for func in txm_functions:
        pos = data.find(func)
        if pos != -1:
            print(f"   FOUND: {func.decode()} at 0x{pos:x}")
            # Show context
            ctx = data[max(0,pos-16):pos+48]
            print(f"   Context: {ctx.hex()}")
    
    # PAC instructions specific
    print(f"\n🔐 PAC Instructions:")
    pac_patterns = {
        'PACIA': b'\x1f\x00\x00\xd5',  # pacia 1716
        'AUTIA': b'\x1f\x00\x00\xd5',  # autia 1716
        'PACIB': b'\x9f\x0b\x01\xd5',  # pacibsp
        'AUTIB': b'\xdf\x0b\x01\xd5',  # autibsp
        'PACDA': b'\x5f\x00\x00\xd5',  # pacda
        'AUTDA': b'\x5f\x00\x00\xd5',  # autda
        'PACGA': b'\xdf\x0f\x00\xd5',  # pacga
    }
    
    for name, pattern in pac_patterns.items():
        count = len(find_patterns(data, {name: pattern})[name])
        if count > 0:
            print(f"   {name}: {count} occurrences")
    
    findings = {
        'header': header,
        'func_patterns': {k: len(v) for k, v in func_patterns.items()},
        'txm_string_count': len(matches),
        'txm_functions_found': len([f for f in txm_functions if data.find(f) != -1])
    }
    
    with open('/home/martin/Jailbreak_13Pro/findings/txm_analysis.json', 'w') as f:
        json.dump(findings, f, indent=2)
    
    print(f"\n💾 Findings saved to findings/txm_analysis.json")

if __name__ == '__main__':
    main()