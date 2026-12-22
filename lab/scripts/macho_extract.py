#!/usr/bin/env python3
"""
Mach-O binary extractor for ARM64 code sections.
Extracts __TEXT/__text section for disassembly.
"""

import struct
import sys
from pathlib import Path

# Add lab directory to path for config import
sys.path.insert(0, str(Path(__file__).parent.parent))
from config import SPTM_BIN, TXM_BIN

# Mach-O constants
MH_MAGIC_64 = 0xfeedfacf
MH_CIGAM_64 = 0xcffaedfe
CPU_TYPE_ARM64 = 0x0100000c
CPU_SUBTYPE_ARM64E = 0x80000000 | 0x00000002

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xb
LC_DYLD_INFO = 0x80000022
LC_DYLD_INFO_ONLY = 0x80000022

S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400

def read_uint32(data, offset):
    return struct.unpack('<I', data[offset:offset+4])[0]

def read_uint64(data, offset):
    return struct.unpack('<Q', data[offset:offset+8])[0]

def parse_macho(data):
    """Parse Mach-O 64-bit header and load commands."""
    if len(data) < 32:
        return None
    
    magic = read_uint32(data, 0)
    if magic not in (MH_MAGIC_64, MH_CIGAM_64):
        return None
    
    is_swapped = magic == MH_CIGAM_64
    endian = '>' if is_swapped else '<'
    
    cputype = read_uint32(data, 4)
    cpusubtype = read_uint32(data, 8)
    filetype = read_uint32(data, 12)
    ncmds = read_uint32(data, 16)
    sizeofcmds = read_uint32(data, 20)
    flags = read_uint32(data, 24)
    
    print(f"Mach-O 64-bit: cputype=0x{cputype:x}, cpusubtype=0x{cpusubtype:x}, filetype={filetype}, ncmds={ncmds}")
    
    offset = 32
    segments = []
    symtab = None
    dysymtab = None
    dyld_info = None
    
    for i in range(ncmds):
        if offset + 8 > len(data):
            break
        cmd = read_uint32(data, offset)
        cmdsize = read_uint32(data, offset + 4)
        
        if cmd == LC_SEGMENT_64:
            # Parse segment command
            segname = data[offset+8:offset+24].rstrip(b'\x00').decode('ascii', errors='ignore')
            vmaddr = read_uint64(data, offset+24)
            vmsize = read_uint64(data, offset+32)
            fileoff = read_uint64(data, offset+40)
            filesize = read_uint64(data, offset+48)
            maxprot = read_uint32(data, offset+56)
            initprot = read_uint32(data, offset+60)
            nsects = read_uint32(data, offset+64)
            flags = read_uint32(data, offset+68)
            
            print(f"  Segment: {segname} vmaddr=0x{vmaddr:x} vmsize=0x{vmsize:x} fileoff=0x{fileoff:x} filesize=0x{filesize:x} nsects={nsects}")
            
            # Parse sections
            sect_offset = offset + 72
            for j in range(nsects):
                if sect_offset + 80 > len(data):
                    break
                sectname = data[sect_offset:sect_offset+16].rstrip(b'\x00').decode('ascii', errors='ignore')
                segname2 = data[sect_offset+16:sect_offset+32].rstrip(b'\x00').decode('ascii', errors='ignore')
                addr = read_uint64(data, sect_offset+32)
                size = read_uint64(data, sect_offset+40)
                offset_in_file = read_uint32(data, sect_offset+48)
                align = read_uint32(data, sect_offset+52)
                reloff = read_uint32(data, sect_offset+56)
                nreloc = read_uint32(data, sect_offset+60)
                flags = read_uint32(data, sect_offset+64)
                reserved1 = read_uint32(data, sect_offset+68)
                reserved2 = read_uint32(data, sect_offset+72)
                reserved3 = read_uint32(data, sect_offset+76)
                
                is_code = (flags & S_ATTR_PURE_INSTRUCTIONS) != 0
                is_some_code = (flags & S_ATTR_SOME_INSTRUCTIONS) != 0
                
                print(f"    Section: {segname2}.{sectname} addr=0x{addr:x} size=0x{size:x} off=0x{offset_in_file:x} flags=0x{flags:x} code={is_code}")
                
                if is_code or sectname == '__text':
                    segments.append({
                        'segname': segname,
                        'sectname': sectname,
                        'addr': addr,
                        'size': size,
                        'offset': offset_in_file,
                        'is_code': True
                    })
                
                sect_offset += 80
                
        elif cmd == LC_SYMTAB:
            symoff = read_uint32(data, offset+8)
            nsyms = read_uint32(data, offset+12)
            stroff = read_uint32(data, offset+16)
            strsize = read_uint32(data, offset+20)
            symtab = {'symoff': symoff, 'nsyms': nsyms, 'stroff': stroff, 'strsize': strsize}
            
        elif cmd == LC_DYSYMTAB:
            pass
            
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            pass
            
        offset += cmdsize
        
    return {
        'cputype': cputype,
        'cpusubtype': cpusubtype,
        'segments': segments,
        'symtab': symtab,
        'entry_point': None  # Would need LC_UNIXTHREAD or LC_MAIN
    }

def extract_text_section(data, macho_info):
    """Extract all executable code sections."""
    code_sections = []
    for seg in macho_info['segments']:
        if seg['is_code'] and seg['size'] > 0:
            start = seg['offset']
            end = start + seg['size']
            if end <= len(data):
                code_sections.append({
                    'name': f"{seg['segname']}.{seg['sectname']}",
                    'addr': seg['addr'],
                    'data': data[start:end],
                    'size': seg['size']
                })
                print(f"Extracted {seg['segname']}.{seg['sectname']}: 0x{seg['size']:x} bytes at VA 0x{seg['addr']:x}")
    return code_sections

def find_function_at_offset(code_data, va_base, target_va_offset):
    """Find function containing a specific virtual address offset."""
    # The target_va_offset is the offset from the start of the __text section
    # We need to find the function prologue (stp x29, x30, [sp, #-0x10]!) before this offset
    pattern = b'\xfd\x7b\xbf\xa9'  # stp x29, x30, [sp, #-0x10]!
    
    # Search backwards from target_va_offset
    for i in range(target_va_offset, max(0, target_va_offset - 1000), -1):
        if i + 4 <= len(code_data):
            if code_data[i:i+4] == pattern:
                return i
    return None

def disassemble_region(code_data, start_offset, length=200):
    """Simple ARM64 disassembly of a region."""
    # This is a very basic disassembler - for real analysis use capstone
    # But we can at least show the bytes and identify key patterns
    print(f"  Bytes at offset 0x{start_offset:x}:")
    for i in range(0, min(length, len(code_data) - start_offset), 16):
        chunk = code_data[start_offset + i:start_offset + i + 16]
        hex_str = ' '.join(f'{b:02x}' for b in chunk)
        print(f"    0x{start_offset + i:08x}: {hex_str}")
        
        # Look for known patterns
        for j in range(len(chunk) - 3):
            word = struct.unpack('<I', chunk[j:j+4])[0]
            # PAC instructions
            if word & 0xffffffe0 == 0xd5000000:  # PAC/AUT family
                print(f"      -> PAC instruction at +{i+j}: 0x{word:08x}")
            # Branch instructions
            elif word & 0xfc000000 == 0x94000000:  # bl
                print(f"      -> BL at +{i+j}: 0x{word:08x}")
            elif word & 0xfffffc00 == 0xd63f0000:  # blr/br/ret
                print(f"      -> BLR/BR/RET at +{i+j}: 0x{word:08x}")

def main():
    sptm_path = SPTM_BIN
    print(f"🔍 Parsing SPTM Mach-O: {sptm_path}")
    
    with open(sptm_path, 'rb') as f:
        data = f.read()
    
    macho_info = parse_macho(data)
    if not macho_info:
        print("❌ Failed to parse Mach-O")
        return 1
    
    code_sections = extract_text_section(data, macho_info)
    
    # The REMAP_REGION_RNX string was at offset 0x29d5 in the raw file
    # But we need to find it in the actual code sections
    print(f"\n🎯 Searching for REMAP_REGION_RNX references...")
    
    for sec in code_sections:
        # Search for the string in code section
        pos = sec['data'].find(b'remap_region_rnx')
        if pos != -1:
            print(f"  FOUND 'remap_region_rnx' in {sec['name']} at offset 0x{pos:x} (VA 0x{sec['addr'] + pos:x})")
            disassemble_region(sec['data'], max(0, pos - 200), 400)
        
        pos = sec['data'].find(b'REMAP_REGION_RNX')
        if pos != -1:
            print(f"  FOUND 'REMAP_REGION_RNX' in {sec['name']} at offset 0x{pos:x} (VA 0x{sec['addr'] + pos:x})")
            disassemble_region(sec['data'], max(0, pos - 200), 400)
        
        # Search for SPTM_FUNCTIONID_REMAP_REGION_RNX
        pos = sec['data'].find(b'SPTM_FUNCTIONID_REMAP_REGION_RNX')
        if pos != -1:
            print(f"  FOUND 'SPTM_FUNCTIONID_REMAP_REGION_RNX' in {sec['name']} at offset 0x{pos:x}")
            disassemble_region(sec['data'], max(0, pos - 200), 400)
        
        # Search for function table entries
        pos = sec['data'].find(b'sptm_uat_endpoint_map')
        while pos != -1:
            print(f"  FOUND 'sptm_uat_endpoint_map' in {sec['name']} at offset 0x{pos:x}")
            disassemble_region(sec['data'], max(0, pos - 100), 200)
            pos = sec['data'].find(b'sptm_uat_endpoint_map', pos + 1)
        
        # Search for auth/pointer auth related
        for keyword in [b'auth_ptr', b'ptrauth', b'pacia', b'autia', b'pacib', b'autib']:
            pos = sec['data'].find(keyword)
            while pos != -1:
                print(f"  FOUND '{keyword.decode()}' in {sec['name']} at offset 0x{pos:x}")
                disassemble_region(sec['data'], max(0, pos - 100), 200)
                pos = sec['data'].find(keyword, pos + 1)

    # Also search in raw data for function table
    print(f"\n🔍 Raw data function table search...")
    raw = data
    # Look for the function ID table pattern
    for keyword in [b'SPTM_FUNCTIONID_', b'sptm_uat_endpoint', b'remap_region']:
        pos = 0
        while True:
            pos = raw.find(keyword, pos)
            if pos == -1:
                break
            print(f"  Raw: '{keyword.decode()}' at 0x{pos:x}")
            # Show context
            start = max(0, pos - 64)
            end = min(len(raw), pos + 128)
            context = raw[start:end]
            print(f"    Context: {context.hex()}")
            pos += 1

if __name__ == '__main__':
    main()