#!/usr/bin/env python3
"""
Analyze backupd binary for SQLite compaction/vacuum functionality.
Focus on CVE-2026-145459 - SQL injection in MobileBackup.
"""

import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import FINDINGS_DIR

def get_symbols(binary_path: Path) -> list:
    """Get symbol table from Mach-O binary."""
    try:
        result = subprocess.run(
            ['nm', '-n', str(binary_path)],
            capture_output=True, text=True, check=True
        )
        return result.stdout.strip().split('\n')
    except Exception as e:
        print(f"Error running nm: {e}")
        return []

def get_strings(binary_path: Path, min_len: int = 4) -> list:
    """Extract strings from binary."""
    try:
        result = subprocess.run(
            ['strings', '-n', str(min_len), str(binary_path)],
            capture_output=True, text=True, check=True
        )
        return result.stdout.strip().split('\n')
    except Exception as e:
        print(f"Error running strings: {e}")
        return []

def search_binary(binary_path: Path, patterns: list) -> dict:
    """Search for patterns in binary."""
    with open(binary_path, 'rb') as f:
        data = f.read()
    
    results = {}
    for pattern in patterns:
        if isinstance(pattern, str):
            pattern_bytes = pattern.encode('utf-8')
        else:
            pattern_bytes = pattern
        
        positions = []
        pos = data.find(pattern_bytes)
        while pos != -1:
            positions.append(pos)
            pos = data.find(pattern_bytes, pos + 1)
        results[pattern] = positions
    return results

def disassemble_region(binary_path: Path, offset: int, length: int = 100) -> list:
    """Disassemble a region of code using objdump or otool."""
    try:
        result = subprocess.run(
            ['otool', '-tv', '-j', '__TEXT.__text', str(binary_path)],
            capture_output=True, text=True, check=True
        )
        return result.stdout.strip().split('\n')
    except Exception as e:
        print(f"Error running otool: {e}")
        return []

def find_function_by_string_ref(binary_path: Path, string_pattern: str) -> list:
    """Find functions that reference a specific string."""
    # Use objdump to find cross-references
    try:
        result = subprocess.run(
            ['otool', '-tv', '-j', '__TEXT.__text', str(binary_path)],
            capture_output=True, text=True, check=True
        )
        # This is a simplified search - in practice would need more sophisticated analysis
        return []
    except Exception as e:
        print(f"Error: {e}")
        return []

def analyze_backupd_cve(binary_path: Path):
    """Analyze backupd for CVE-2026-145459 related code."""
    print(f"🔍 Analyzing {binary_path}")
    print(f"   Size: {binary_path.stat().st_size} bytes")
    
    # Search for key strings related to SQLite compaction/vacuum
    key_strings = [
        "MBShouldCompactFileAtRelativePath",
        "_MBShouldCompactFileAtRelativePath",
        "compactSQLiteDatabaseAtPath",
        "_compactSQLiteDatabaseAtPath",
        "shouldVacuum",
        "VACUUM",
        "vacuum",
        "sqlite3_exec",
        "sqlite3_prepare",
        "sqlite3_step",
        "sqlite3_bind",
        "sqlite3_reset",
        "sqlite3_finalize",
        "sqlite3_open",
        "sqlite3_close",
        "backupPathsToFailSQLiteCompactionRegex",
        "shouldForceVacuumForSQLiteBackup",
        "compactedSQLiteFileCount",
        "scrubbedSQLiteFileCount",
    ]
    
    print("\n🔍 Searching for key strings...")
    string_refs = search_binary(binary_path, key_strings)
    
    for pattern, positions in string_refs.items():
        if positions:
            print(f"  ✅ '{pattern}': found at {len(positions)} positions")
            for pos in positions[:5]:
                print(f"     File offset: 0x{pos:x}")
        else:
            print(f"  ❌ '{pattern}': NOT FOUND")
    
    # Search for Objective-C method selectors related to compaction
    objc_methods = [
        "compactSQLiteDatabaseAtPath:",
        "shouldVacuum",
        "shouldForceVacuumForSQLiteBackup",
        "compactedSQLiteFileCount",
        "scrubbedSQLiteFileCount",
        "backupPathsToFailSQLiteCompactionRegex",
        "compactSQLiteDatabaseAtPath:toPath:error:",
        "compactSQLiteDatabaseAtPath:temporaryDirectory:account:error:",
        "upgradeWithVersion:shouldVacuum:",
        "_compactSQLiteDatabaseAtPath:temporaryDirectory:account:error:",
        "_compactSQLiteDatabaseAtPath:file:error:",
        "markDatabaseWithSQLiteCompactionFailure:error:",
    ]
    
    print("\n🔍 Searching for Objective-C method selectors...")
    objc_refs = search_binary(binary_path, objc_methods)
    
    for pattern, positions in objc_refs.items():
        if positions:
            print(f"  ✅ '{pattern}': found at {len(positions)} positions")
            for pos in positions[:5]:
                print(f"     File offset: 0x{pos:x}")
        else:
            print(f"  ❌ '{pattern}': NOT FOUND")
    
    # Get all strings for manual review
    print("\n🔍 Extracting all strings (this may take a moment)...")
    all_strings = get_strings(binary_path, min_len=8)
    
    # Filter for SQLite/backup related strings
    sqlite_strings = [s for s in all_strings if any(kw in s.lower() for kw in [
        'sqlite', 'vacuum', 'compact', 'backup', 'compaction', 'relative', 'path',
        'mbsqlite', 'mbck', 'mberror', 'mbf', 'sqlite3', 'mbsql'
    ])]
    
    print(f"\n📋 Found {len(sqlite_strings)} SQLite/backup related strings:")
    for s in sqlite_strings[:50]:
        print(f"  {s}")
    
    if len(sqlite_strings) > 50:
        print(f"  ... and {len(sqlite_strings) - 50} more")
    
    # Save findings
    findings = {
        'binary': str(binary_path),
        'size': binary_path.stat().st_size,
        'key_string_positions': {k: v for k, v in string_refs.items() if v},
        'objc_method_positions': {k: v for k, v in objc_refs.items() if v},
        'sqlite_strings': sqlite_strings,
    }
    
    import json
    output_file = FINDINGS_DIR / 'backupd_analysis.json'
    with open(output_file, 'w') as f:
        json.dump(findings, f, indent=2)
    print(f"\n💾 Findings saved to {output_file}")

def compare_binaries(bin1: Path, bin2: Path, label1: str, label2: str):
    """Compare two binaries for differences."""
    print(f"\n🔍 Comparing {label1} vs {label2}...")
    
    with open(bin1, 'rb') as f1, open(bin2, 'rb') as f2:
        data1 = f1.read()
        data2 = f2.read()
    
    if len(data1) != len(data2):
        print(f"  Size difference: {label1}={len(data1)} bytes, {label2}={len(data2)} bytes")
    else:
        print(f"  Same size: {len(data1)} bytes")
    
    # Byte-by-byte comparison (first 1MB for speed)
    max_compare = min(1024*1024, len(data1))
    diff_count = 0
    for i in range(max_compare):
        if data1[i] != data2[i]:
            diff_count += 1
            if diff_count <= 20:
                print(f"  Diff at 0x{i:x}: {label1}={data1[i]:02x}, {label2}={data2[i]:02x}")
    
    if diff_count > 20:
        print(f"  ... and {diff_count - 20} more differences")
    
    # Search for specific function differences
    # Look for the _MBShouldCompactFileAtRelativePath function
    patterns = [
        b"_MBShouldCompactFileAtRelativePath",
        b"MBShouldCompactFileAtRelativePath",
        b"compactSQLiteDatabaseAtPath",
        b"shouldVacuum",
        b"backupPathsToFailSQLiteCompactionRegex",
    ]
    
    print(f"\n🔍 Checking specific patterns in both binaries...")
    for pattern in patterns:
        pos1 = data1.find(pattern)
        pos2 = data2.find(pattern)
        print(f"  '{pattern.decode()}':")
        print(f"    {label1}: {'FOUND at 0x%x' % pos1 if pos1 >= 0 else 'NOT FOUND'}")
        print(f"    {label2}: {'FOUND at 0x%x' % pos2 if pos2 >= 0 else 'NOT FOUND'}")

def main():
    # Binary paths
    backupd_273 = Path('/home/martin/Nobreak/lab/extracted_binaries/27.3/backupd')
    
    # Check if 27.3.1 binary exists
    backupd_2731 = Path('/home/martin/Nobreak/lab/extracted_binaries/27.3.1/backupd')
    
    if not backupd_273.exists():
        print(f"❌ {backupd_273} not found!")
        return
    
    # Analyze 27.3 binary
    analyze_backupd_cve(backupd_273)
    
    # If 27.3.1 binary available, compare
    if backupd_2731.exists():
        compare_binaries(backupd_273, backupd_2731, '27.3 (24C69)', '27.3.1 (24C101)')
    else:
        print(f"\n⚠️  27.3.1 binary not found at {backupd_2731}")
        print("   Waiting for 27.3.1 AEA extraction to complete...")

if __name__ == '__main__':
    main()