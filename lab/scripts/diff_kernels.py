#!/usr/bin/env python3
"""
Kernel Diff Analysis: 27.3 vs 27.3.1 vs 27.4 beta
Identifies code changes (not just metadata) for N-day hunting
"""

import struct
import json
import subprocess
import sys
from pathlib import Path

# Add lab directory to path for config import
sys.path.insert(0, str(Path(__file__).parent.parent))
from config import KERNELCACHE_273, KERNELCACHE_2731, KERNELCACHE_274B1, FINDINGS_DIR

def run_cmd(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def find_functions(data: bytes) -> list:
    """Find ARM64 function entry points (stp x29, x30, [sp, #-0x10]!)"""
    pattern = b'\xfd\x7b\xbf\xa9'  # stp x29, x30, [sp, #-0x10]!
    functions = []
    pos = data.find(pattern)
    while pos != -1:
        functions.append(pos)
        pos = data.find(pattern, pos + 1)
    return functions

def extract_function_bytes(data: bytes, start: int, max_len: int = 512) -> bytes:
    """Extract function bytes from entry point."""
    # Simple heuristic: function ends at next function or ret
    ret_patterns = [b'\xc0\x03\x5f\xd6', b'\x00\x02\x1f\xd6']  # ret, br xN
    end = start + max_len
    for pattern in ret_patterns:
        pos = data.find(pattern, start, end)
        if pos != -1:
            end = min(end, pos + 4)
            break
    return data[start:end]

def hash_function(func_bytes: bytes) -> str:
    import hashlib
    return hashlib.md5(func_bytes).hexdigest()[:16]

def diff_kernels(kernel1_path: Path, kernel2_path: Path, label1: str, label2: str):
    print(f"🔍 Diffing kernels:")
    print(f"   {label1}: {kernel1_path}")
    print(f"   {label2}: {kernel2_path}")
    
    with open(kernel1_path, 'rb') as f:
        data1 = f.read()
    with open(kernel2_path, 'rb') as f:
        data2 = f.read()
    
    print(f"   {label1} size: {len(data1)} bytes")
    print(f"   {label2} size: {len(data2)} bytes")
    print(f"   Size diff: {len(data2) - len(data1):+d} bytes")
    
    # Quick byte-level diff
    if len(data1) == len(data2):
        diffs = [(i, data1[i], data2[i]) for i in range(len(data1)) if data1[i] != data2[i]]
        print(f"   Byte differences: {len(diffs)}")
        
        # Group into regions
        regions = []
        in_region = False
        start = 0
        for i, _, _ in diffs:
            if not in_region:
                in_region = True
                start = i
            elif i != start + len(regions) if regions else True:
                pass  # contiguous
        # Better grouping
        if diffs:
            regions = []
            region_start = diffs[0][0]
            region_end = diffs[0][0]
            for i, _, _ in diffs[1:]:
                if i <= region_end + 16:  # within 16 bytes
                    region_end = i
                else:
                    regions.append((region_start, region_end))
                    region_start = i
                    region_end = i
            regions.append((region_start, region_end))
            
            print(f"   Diff regions: {len(regions)}")
            for start, end in regions[:20]:
                print(f"      0x{start:x} - 0x{end:x} ({end-start+1} bytes)")
                print(f"         {label1}: {data1[start:start+32].hex()}")
                print(f"         {label2}: {data2[start:start+32].hex()}")
    else:
        print(f"   Different sizes - structural changes")
    
    # Function-level analysis
    print(f"\n🔧 Function-level analysis...")
    funcs1 = find_functions(data1)
    funcs2 = find_functions(data2)
    print(f"   {label1} functions (stp prologue): {len(funcs1)}")
    print(f"   {label2} functions (stp prologue): {len(funcs2)}")
    
    # Sample function hashes
    func_hashes1 = {}
    for addr in funcs1[:1000]:  # Sample first 1000
        func_bytes = extract_function_bytes(data1, addr)
        if len(func_bytes) > 16:
            func_hashes1[addr] = hash_function(func_bytes)
    
    func_hashes2 = {}
    for addr in funcs2[:1000]:
        func_bytes = extract_function_bytes(data2, addr)
        if len(func_bytes) > 16:
            func_hashes2[addr] = hash_function(func_bytes)
    
    # Find changed functions (same offset, different hash)
    changed = []
    for addr in func_hashes1:
        if addr in func_hashes2 and func_hashes1[addr] != func_hashes2[addr]:
            changed.append(addr)
    
    print(f"   Functions at same offset with different code: {len(changed)}")
    for addr in changed[:20]:
        print(f"      0x{addr:x}: {func_hashes1[addr]} -> {func_hashes2[addr]}")
    
    # Search for specific patterns that indicate security fixes
    security_patterns = {
        b'bounds': 'bounds check',
        b'check': 'validation',
        b'verify': 'verification',
        b'panic': 'panic',
        b'assert': 'assertion',
        b'overflow': 'overflow check',
        b'validate': 'validation',
        b'sanitize': 'sanitization',
        b'kalloc': 'kalloc change',
        b'zalloc': 'zone alloc change',
        b'copyin': 'copyin change',
        b'copyout': 'copyout change',
        b'vm_map': 'vm_map change',
        b'pmap_': 'pmap change',
        b'proc_': 'proc change',
        b'cred_': 'cred change',
        b'ucred': 'ucred change',
        b'suser': 'suser change',
        b'secure': 'secure change',
        b'entitle': 'entitlement change',
        b'amfi': 'AMFI change',
        b'cs_': 'code signing change',
        b'trust': 'trust change',
        b'sign': 'signing change',
        b'pac_': 'PAC change',
        b'pacia': 'PAC instruction',
        b'autia': 'PAC instruction',
        b'pacib': 'PAC instruction',
        b'autib': 'PAC instruction',
    }
    
    print(f"\n🛡️ Security-related pattern changes:")
    for pattern, desc in security_patterns.items():
        pos1 = data1.find(pattern)
        pos2 = data2.find(pattern)
        if pos1 != pos2:
            print(f"   {desc} ({pattern}): pos changed {pos1} -> {pos2}")
    
    # Save diff summary
    findings = {
        'label1': label1,
        'label2': label2,
        'size1': len(data1),
        'size2': len(data2),
        'size_diff': len(data2) - len(data1),
        'byte_diffs': len(diffs) if len(data1) == len(data2) else 'size_mismatch',
        'diff_regions': len(regions) if len(data1) == len(data2) else 'size_mismatch',
        'functions1': len(funcs1),
        'functions2': len(funcs2),
        'changed_functions': len(changed)
    }
    
    return findings

def main():
    kernel_273 = KERNELCACHE_273
    kernel_2731 = KERNELCACHE_2731
    
    findings_273_2731 = diff_kernels(kernel_273, kernel_2731, '27.3 (24C69)', '27.3.1 (24C101)')
    
    # Save
    output_path = FINDINGS_DIR / 'kernel_diff_273_2731.json'
    with open(output_path, 'w') as f:
        json.dump(findings_273_2731, f, indent=2)
    
    print(f"\n💾 Diff saved to {output_path}")
    
    # Also check for 27.4 beta if available
    if KERNELCACHE_274B1.exists():
        print(f"\n{'='*60}")
        diff_kernels(kernel_273, KERNELCACHE_274B1, '27.3 (24C69)', '27.4b1')

if __name__ == '__main__':
    main()