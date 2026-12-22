#!/usr/bin/env python3
"""
TXM QA Automation & PCC Research Build Path Analysis v2
Uses correct TXM Mach-O layout with file offsets.
"""

import struct
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import TXM_BIN, FINDINGS_DIR

def parse_macho_txm(data: bytes) -> dict:
    """Parse TXM Mach-O with correct layout."""
    magic = struct.unpack('<I', data[:4])[0]
    if magic not in (0xfeedfacf, 0xcffaedfe):
        return {}
    
    # Handle endianness
    endian = '<' if magic == 0xfeedfacf else '>'
    
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack(endian + 'IIIIII', data[4:28])
    
    offset = 32
    sections = {}
    segments = {}
    
    for i in range(ncmds):
        if offset + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack(endian + 'II', data[offset:offset+8])
        
        if cmd == 0x19:  # LC_SEGMENT_64
            seg_data = data[offset:offset+cmdsize]
            if len(seg_data) < 72:
                continue
            segname = seg_data[8:24].decode('ascii', errors='ignore').rstrip('\x00')
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags = struct.unpack(endian + 'QQQQIIII', seg_data[24:72])
            
            segments[segname] = {
                'vmaddr': vmaddr,
                'vmsize': vmsize,
                'fileoff': fileoff,
                'filesize': filesize,
                'maxprot': maxprot,
                'initprot': initprot,
                'nsects': nsects,
                'flags': flags
            }
            
            for j in range(nsects):
                sect_off = 72 + j * 80
                if sect_off + 80 > len(seg_data):
                    break
                sect_data = seg_data[sect_off:sect_off+80]
                sectname = sect_data[0:16].decode('ascii', errors='ignore').rstrip('\x00')
                segname2 = sect_data[16:32].decode('ascii', errors='ignore').rstrip('\x00')
                addr = struct.unpack(endian + 'Q', sect_data[32:40])[0]
                size = struct.unpack(endian + 'Q', sect_data[40:48])[0]
                off = struct.unpack(endian + 'Q', sect_data[48:56])[0]
                align = struct.unpack(endian + 'I', sect_data[56:60])[0]
                
                key = f"{segname2}.{sectname}"
                sections[key] = {
                    'addr': addr,
                    'size': size,
                    'fileoff': off,  # This might not be actual file offset!
                    'align': align,
                    'segname': segname2,
                    'sectname': sectname
                }
        
        offset += cmdsize
        if cmdsize == 0:
            break
    
    return {'segments': segments, 'sections': sections}

def find_string_refs(data: bytes, target_strings: list) -> dict:
    """Find all occurrences of target strings."""
    results = {}
    for target in target_strings:
        target_bytes = target.encode('utf-8')
        positions = []
        pos = data.find(target_bytes)
        while pos != -1:
            positions.append(pos)
            pos = data.find(target_bytes, pos + 1)
        results[target] = positions
    return results

def decode_adrp(instr: int, pc: int) -> tuple:
    """Decode ADRP instruction."""
    rd = instr & 0x1f
    immlo = (instr >> 29) & 0x3
    immhi = (instr >> 5) & 0x7fffff
    imm = (immhi << 2) | immlo
    if imm & 0x100000:
        imm |= 0xffe00000
    target_page = (pc & ~0xfff) + (imm << 12)
    return target_page, rd

def decode_add_imm(instr: int) -> tuple:
    """Decode ADD (immediate)."""
    rd = instr & 0x1f
    rn = (instr >> 5) & 0x1f
    imm12 = (instr >> 10) & 0xfff
    shift = (instr >> 22) & 0x3
    if shift == 1:
        imm12 <<= 12
    return rd, rn, imm12

def decode_ldr_literal(instr: int, pc: int) -> tuple:
    """Decode LDR (literal)."""
    rt = instr & 0x1f
    imm19 = (instr >> 5) & 0x7ffff
    if imm19 & 0x40000:
        imm19 |= 0xfff80000
    target = pc + (imm19 << 2)
    return rt, target

def va_to_file_offset(va: int, sections: dict) -> int:
    """Convert VA to file offset using section mapping."""
    # Find section containing this VA
    for name, info in sections.items():
        if info['addr'] <= va < info['addr'] + info['size']:
            # Check if this is a text section with known file mapping
            if 'TEXT_EXEC' in name or 'TEXT.' in name:
                # For __TEXT_EXEC.__text, we know fileoff=0x2c000
                if info.get('segname') == '__TEXT_EXEC' and info.get('sectname') == '__text':
                    return info.get('fileoff', 0) + (va - info['addr'])
                # For __TEXT sections, fileoff=0
                if info.get('segname') == '__TEXT':
                    return va - info['addr']
    return None

def main():
    print("🔍 TXM QA Automation & PCC Research Build Path Analysis v2")
    
    with open(TXM_BIN, 'rb') as f:
        data = f.read()
    
    print(f"TXM binary size: {len(data)} bytes")
    
    # Parse Mach-O
    macho = parse_macho_txm(data)
    sections = macho['sections']
    segments = macho['segments']
    
    print("\n📋 Segments:")
    for name, info in segments.items():
        print(f"  {name}: VA=0x{info['vmaddr']:x} Size=0x{info['vmsize']:x} FileOff=0x{info['fileoff']:x} FileSize=0x{info['filesize']:x}")
    
    print("\n📋 Sections:")
    for name, info in sections.items():
        print(f"  {name}: VA=0x{info['addr']:x} Size=0x{info['size']:x} Off=0x{info['fileoff']:x}")
    
    # Known TXM layout (from manual parsing):
    # __TEXT: VA=0xfffffff017004000, FileOff=0x0, Size=0x1c000
    # __TEXT.__cstring: VA=0xfffffff017004820, FileOff=0x820 (actual), Size=0x6626
    # __TEXT_EXEC.__text: VA=0xfffffff017030000, FileOff=0x2c000, Size=0x49d98
    
    # QA/PCC strings are at file offsets ~0x1000-0x1200, within __TEXT segment
    # They are in __TEXT.__cstring section
    
    target_strings = [
        "developer mode enabled due to QA automation",
        "developer mode enabled due to PCC research build",
        "developer mode disabled due to PCC release build",
        "developer mode enabled due to system policy configuration",
        "developer mode disabled due to platform code strict policy",
        "disallowed executable debug mapping",
        "disallowed writable debug mapping due to developer mode",
        "disallowed writable debug mapping due to address space",
        "com.apple.private.cs.debugger",
        "unable to accelerate/decelerate entitlements",
        "com.apple.amfid",
        "com.apple.private.amfi.can-load-cdhash",
    ]
    
    print("\n🎯 String Location Analysis:")
    string_refs = find_string_refs(data, target_strings)
    
    cstring_va = 0xfffffff017004820
    cstring_fileoff = 0x820  # Actual file offset within __TEXT segment
    text_exec_va = 0xfffffff017030000
    text_exec_fileoff = 0x2c000
    text_exec_size = 0x49d98
    
    for string, positions in string_refs.items():
        if positions:
            print(f"\n  String: '{string}'")
            for pos in positions:
                print(f"    File offset: 0x{pos:x}")
                # Calculate VA in __TEXT.__cstring
                if pos >= cstring_fileoff:
                    str_va = cstring_va + (pos - cstring_fileoff)
                    print(f"    VA (in __TEXT.__cstring): 0x{str_va:x}")
                    print(f"    Page: 0x{str_va & ~0xfff:x}")
    
    # Analyze __TEXT_EXEC.__text for cross-references
    print(f"\n🔍 Cross-Reference Analysis in __TEXT_EXEC.__text:")
    print(f"  Text VA range: 0x{text_exec_va:x} - 0x{text_exec_va + text_exec_size:x}")
    print(f"  Text file range: 0x{text_exec_fileoff:x} - 0x{text_exec_fileoff + text_exec_size:x}")
    
    text_data = data[text_exec_fileoff:text_exec_fileoff + text_exec_size]
    print(f"  Text data size: {len(text_data)} bytes")
    
    # Target string VAs for QA/PCC
    qa_strings = [
        ("QA automation", "developer mode enabled due to QA automation"),
        ("PCC research", "developer mode enabled due to PCC research build"),
        ("PCC release", "developer mode disabled due to PCC release build"),
    ]
    
    qa_vas = {}
    for label, string in qa_strings:
        string_bytes = string.encode('utf-8')
        pos = data.find(string_bytes)
        if pos != -1 and pos >= cstring_fileoff:
            str_va = cstring_va + (pos - cstring_fileoff)
            qa_vas[label] = str_va
            print(f"  {label}: VA=0x{str_va:x}, page=0x{str_va & ~0xfff:x}")
    
    # Search for ADRP instructions pointing to string pages
    print("\n🔍 Searching for string references in code...")
    
    for i in range(0, len(text_data) - 4, 4):
        instr = struct.unpack('<I', text_data[i:i+4])[0]
        pc = text_exec_va + i
        
        # Check for ADRP
        if (instr & 0x9f000000) == 0x90000000:
            target_page, rd = decode_adrp(instr, pc)
            
            # Check if this ADRP targets any QA/PCC string page
            for label, str_va in qa_vas.items():
                str_page = str_va & ~0xfff
                if target_page == str_page:
                    print(f"\n  🎯 ADRP x{rd} at 0x{pc:x} (off 0x{i:x}) -> page 0x{target_page:x} ({label})")
                    
                    # Check next instructions for ADD/LDR using x{rd}
                    for j in range(1, 6):
                        if i + j*4 + 4 <= len(text_data):
                            next_instr = struct.unpack('<I', text_data[i+j*4:i+j*4+4])[0]
                            next_pc = pc + j*4
                            
                            # ADD xN, x{rd}, #imm
                            if (next_instr & 0xffe0001f) == (0x91000000 | (rd << 5)):
                                rd2, rn, imm = decode_add_imm(next_instr)
                                if rn == rd:
                                    target_va = target_page + imm
                                    print(f"    ADD x{rd2}, x{rn}, #{imm} at 0x{next_pc:x} -> VA 0x{target_va:x}")
                                    if target_va == str_va:
                                        print(f"    ✅ EXACT MATCH to '{label}' string!")
                            
                            # LDR xN, [x{rd}, #imm]
                            elif (next_instr & 0xffe00000) == 0xf9400000:
                                rn = (next_instr >> 5) & 0x1f
                                if rn == rd:
                                    rt = next_instr & 0x1f
                                    imm12 = (next_instr >> 10) & 0xfff
                                    target_va = target_page + (imm12 << 3)
                                    print(f"    LDR x{rt}, [x{rn}, #{imm12*8}] at 0x{next_pc:x} -> VA 0x{target_va:x}")
                            
                            # LDR (literal) - direct PC-relative
                            elif (next_instr & 0xffc00000) == 0x58000000:
                                rt, target = decode_ldr_literal(next_instr, next_pc)
                                if target == str_va:
                                    print(f"    LDR x{rt}, =0x{target:x} at 0x{next_pc:x} ✅ DIRECT REF")
    
    # Also search for the enforcement logic - look for strings in code
    print("\n🔍 Searching for enforcement-related strings in __TEXT_EXEC.__text:")
    enforcement_strings = [
        b"disallowed",
        b"developer mode",
        b"QA automation",
        b"PCC research",
        b"PCC release",
        b"amfid",
        b"entitlement",
    ]
    
    for target in enforcement_strings:
        pos = text_data.find(target)
        if pos != -1:
            va = text_exec_va + pos
            print(f"  Found '{target.decode()}' at text offset 0x{pos:x} (VA 0x{va:x})")
            # Disassemble around it
            start = max(0, pos - 32)
            end = min(len(text_data), pos + 64)
            print(f"    Context:")
            for k in range(start, end, 4):
                if k + 4 <= len(text_data):
                    w = struct.unpack('<I', text_data[k:k+4])[0]
                    pc = text_exec_va + k
                    marker = " <--" if k == pos else ""
                    print(f"      0x{pc:x}: 0x{w:08x}{marker}")
    
    # Save findings
    output = {
        'segments': segments,
        'sections': {k: v for k, v in sections.items()},
        'string_positions': {k: v for k, v in string_refs.items() if v},
        'qa_string_vas': qa_vas,
    }
    
    output_file = FINDINGS_DIR / 'txm_qa_analysis_v2.json'
    with open(output_file, 'w') as f:
        json.dump(output, f, indent=2, default=str)
    print(f"\n💾 Results saved to {output_file}")

if __name__ == '__main__':
    main()