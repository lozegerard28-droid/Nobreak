#!/usr/bin/env python3
"""
Nobreak Lab Configuration
Centralized paths for research data and tools.
"""

import os
from pathlib import Path

# Base directory resolution
# Priority: NOBREAK_DATA_DIR env var > NOBREAK_ROOT env var > auto-detect
def _resolve_base_dir() -> Path:
    # 1. Explicit data directory
    if 'NOBREAK_DATA_DIR' in os.environ:
        return Path(os.environ['NOBREAK_DATA_DIR']).expanduser().resolve()
    
    # 2. Explicit root directory
    if 'NOBREAK_ROOT' in os.environ:
        return (Path(os.environ['NOBREAK_ROOT']).expanduser().resolve() / 'data')
    
    # 3. Auto-detect from this file's location
    lab_dir = Path(__file__).parent.resolve()
    project_root = lab_dir.parent
    
    # Check for data in project
    local_data = project_root / 'data'
    if local_data.exists():
        return local_data
    
    # Check for original Jailbreak_13Pro location
    original = Path('/home/martin/Jailbreak_13Pro/data')
    if original.exists():
        return original
    
    # Fallback to current directory
    return Path.cwd() / 'data'

# Resolved base directory
BASE_DIR = _resolve_base_dir()

# Data file paths
SPTM_BIN = BASE_DIR / 'sptm.bin'
SPTM_2731_BIN = BASE_DIR / 'sptm_27.3.1.bin'
TXM_BIN = BASE_DIR / 'txm.bin'
TXM_2731_BIN = BASE_DIR / 'txm_27.3.1.bin'
KERNELCACHE_273 = BASE_DIR / 'kernelcache.macho'
KERNELCACHE_2731 = BASE_DIR / 'kernelcache_27.3.1.macho'
KERNELCACHE_274B1 = BASE_DIR / 'kernelcache_27.4b1.macho'

# Findings output directory
FINDINGS_DIR = Path(__file__).parent.parent / 'research' / 'findings'
FINDINGS_DIR.mkdir(parents=True, exist_ok=True)

# Logs directory
LOGS_DIR = Path(__file__).parent.parent / 'research' / 'notes'
LOGS_DIR.mkdir(parents=True, exist_ok=True)

def verify_data_files() -> dict:
    """Verify all expected data files exist."""
    files = {
        'sptm.bin': SPTM_BIN,
        'sptm_27.3.1.bin': SPTM_2731_BIN,
        'txm.bin': TXM_BIN,
        'txm_27.3.1.bin': TXM_2731_BIN,
        'kernelcache.macho (27.3)': KERNELCACHE_273,
        'kernelcache_27.3.1.macho': KERNELCACHE_2731,
        'kernelcache_27.4b1.macho': KERNELCACHE_274B1,
    }
    
    result = {}
    for name, path in files.items():
        result[name] = {
            'path': str(path),
            'exists': path.exists(),
            'size': path.stat().st_size if path.exists() else 0
        }
    return result

if __name__ == '__main__':
    import json
    print(f"Nobreak Lab Config")
    print(f"Base directory: {BASE_DIR}")
    print(f"Findings directory: {FINDINGS_DIR}")
    print(f"Logs directory: {LOGS_DIR}")
    print()
    print("Data files:")
    for name, info in verify_data_files().items():
        status = "✅" if info['exists'] else "❌"
        size_str = f" ({info['size']/1024/1024:.1f} MB)" if info['exists'] else ""
        print(f"  {status} {name}: {info['path']}{size_str}")