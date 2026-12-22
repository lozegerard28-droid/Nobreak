#!/usr/bin/env python3
"""
Disassemble SPTM __TEXT_EXEC.__text section focusing on REMAP_REGION_RNX and related functions.
"""

import struct
import sys
from pathlib import Path

# Add lab directory to path for config import
sys.path.insert(0, str(Path(__file__).parent.parent))
from config import SPTM_BIN

# ARM64 instruction patterns (little-endian)
# stp x29, x30, [sp, #-0x10]! = 0xa9bf7bfd
# ldp x29, x30, [sp], #0x10 = 0xa8c17bfd
# ret = 0xd65f03c0
# bl = 0x94xxxxxx
# blr = 0xd63fxxxx
# br = 0xd61fxxxx
# adrp = 0x90xxxxxx
# ldr = 0xf8xxxxxx / 0x58xxxxxx
# str = 0xf8xxxxxx / 0xb8xxxxxx
# cmp = 0xf1xxxxxx
# b.cond = 0x54xxxxxx
# b = 0x14xxxxxx
# cbz = 0xb4xxxxxx
# cbnz = 0xb5xxxxxx
# tbz = 0xb6xxxxxx
# tbnz = 0xb7xxxxxx
# pacia = 0xd503201f (pacia 1716)
# autia = 0xd503201f (autia 1716) - same encoding
# pacib = 0xd503233f (pacibsp)
# autib = 0xd503235f (autibsp)

def decode_arm64_insn(word, addr):
    """Very basic ARM64 instruction decode for key patterns."""
    # PAC instructions (system register space)
    if (word & 0x1f000000) == 0x1f000000:
        op = word & 0x001f0000
        if op == 0x00000000:  # pacia/autia
            return f"pacia/autia"
        elif op == 0x00030000:  # pacib/autib
            return f"pacib/autib"
        elif op == 0x00040000:  # pacda/autda
            return f"pacda/autda"
        elif op == 0x00070000:  # pacga
            return f"pacga"
    
    # Branch instructions
    if (word & 0xfc000000) == 0x94000000:  # bl
        imm26 = word & 0x03ffffff
        target = addr + (imm26 << 2)
        return f"bl 0x{target:x}"
    elif (word & 0xfc000000) == 0x14000000:  # b
        imm26 = word & 0x03ffffff
        target = addr + (imm26 << 2)
        return f"b 0x{target:x}"
    elif (word & 0xfffffc00) == 0xd61f0000:  # br
        rn = (word >> 5) & 0x1f
        return f"br x{rn}"
    elif (word & 0xfffffc00) == 0xd63f0000:  # blr
        rn = (word >> 5) & 0x1f
        return f"blr x{rn}"
    elif (word & 0xfffffc00) == 0xd65f0000:  # ret
        return f"ret"
    
    # Conditional branch
    if (word & 0xff000000) == 0x54000000:  # b.cond
        cond = (word >> 24) & 0xf
        imm19 = (word >> 5) & 0x7ffff
        target = addr + (imm19 << 2)
        conds = ['eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al','nv']
        return f"b.{conds[cond]} 0x{target:x}"
    
    # Compare and branch
    if (word & 0xff000000) == 0xb4000000:  # cbz
        rn = word & 0x1f
        imm19 = (word >> 5) & 0x7ffff
        target = addr + (imm19 << 2)
        return f"cbz x{rn}, 0x{target:x}"
    if (word & 0xff000000) == 0xb5000000:  # cbnz
        rn = word & 0x1f
        imm19 = (word >> 5) & 0x7ffff
        target = addr + (imm19 << 2)
        return f"cbnz x{rn}, 0x{target:x}"
    
    # Load/Store
    if (word & 0xbfc00000) == 0xf8000000:  # ldr/str (register offset)
        return f"ldr/str (reg)"
    if (word & 0x3b000000) == 0x18000000:  # ldr/str (immediate)
        return f"ldr/str (imm)"
    if (word & 0x3b000000) == 0x19000000:  # ldr/str (immediate, scaled)
        return f"ldr/str (imm)"
    if (word & 0x3b000000) == 0x38000000:  # ldur/stur
        return f"ldur/stur"
    if (word & 0x3b000000) == 0x39000000:  # ldur/stur (scaled)
        return f"ldur/stur"
    
    # ADRP
    if (word & 0x9f000000) == 0x90000000:
        return "adrp"
    
    # MOVZ/MOVN/MOVK
    if (word & 0x1f800000) == 0x12800000:
        return "movz"
    if (word & 0x1f800000) == 0x14800000:
        return "movn"
    if (word & 0x1f800000) == 0x16800000:
        return "movk"
    
    return None

def disassemble_region(code_data, start_offset, length=200, base_addr=0xfffffff027098000):
    """Disassemble a region of code."""
    print(f"\n  Disassembly at file offset 0x{start_offset:x} (VA 0x{base_addr + start_offset:x}):")
    for i in range(0, min(length, len(code_data) - start_offset), 4):
        if start_offset + i + 4 > len(code_data):
            break
        word = struct.unpack('<I', code_data[start_offset + i:start_offset + i + 4])[0]
        addr = base_addr + start_offset + i
        decoded = decode_arm64_insn(word, addr)
        if decoded:
            print(f"    0x{addr:x}: 0x{word:08x}  {decoded}")
        else:
            # Show raw for unknown
            print(f"    0x{addr:x}: 0x{word:08x}  .word 0x{word:08x}")

def find_function_start(code_data, target_offset, base_addr):
    """Find function prologue (stp x29, x30, [sp, #-0x10]!) before target."""
    pattern = 0xa9bf7bfd  # stp x29, x30, [sp, #-0x10]!
    # Search backwards
    for i in range(target_offset, max(0, target_offset - 500), -4):
        if i + 4 <= len(code_data):
            word = struct.unpack('<I', code_data[i:i+4])[0]
            if word == pattern:
                return i
    return None

def main():
    sptm_path = SPTM_BIN
    print(f"🔍 Disassembling SPTM __TEXT_EXEC.__text")
    
    with open(sptm_path, 'rb') as f:
        data = f.read()
    
    # Parse Mach-O to find __TEXT_EXEC.__text
    # We know from previous analysis:
    # __TEXT_EXEC.__text: VA 0xfffffff027098000, fileoff 0x94000, size 0x5cdac
    
    text_offset = 0x94000
    text_size = 0x5cdac
    text_va = 0xfffffff027098000
    
    text_data = data[text_offset:text_offset + text_size]
    print(f"📝 __TEXT_EXEC.__text: {len(text_data)} bytes at VA 0x{text_va:x}")
    
    # Search for REMAP_REGION_RNX in the function table (cstrings)
    # The function table is in __TEXT.__cstring at fileoff 0x8b0
    cstring_offset = 0x8b0
    cstring_size = 0x15360
    cstring_data = data[cstring_offset:cstring_offset + cstring_size]
    
    # Find SPTM_FUNCTIONID_REMAP_REGION_RNX
    func_name = b'SPTM_FUNCTIONID_REMAP_REGION_RNX'
    pos = cstring_data.find(func_name)
    if pos != -1:
        print(f"✅ Found '{func_name.decode()}' in cstrings at offset 0x{pos:x}")
        # The function table is an array of function pointers
        # Each entry: name string, then function pointer
        # Look at context around it
        start = max(0, pos - 64)
        end = min(len(cstring_data), pos + 128)
        context = cstring_data[start:end]
        print(f"  Context: {context.hex()}")
    
    # Now search in the actual code section for the function
    print(f"\n🔍 Searching for REMAP_REGION_RNX function in code...")
    
    # The function table likely maps function IDs to function pointers
    # Let's look for the function pointer table in __DATA or __DATA_CONST
    
    # Search for the string "remap_region_rnx" in code section (might be debug output)
    for keyword in [b'remap_region_rnx', b'REMAP_REGION_RNX', b'sptm_uat_endpoint_map']:
        pos = 0
        while True:
            pos = text_data.find(keyword, pos)
            if pos == -1:
                break
            print(f"  Found '{keyword.decode()}' at code offset 0x{pos:x} (VA 0x{text_va + pos:x})")
            # Find function start
            func_start = find_function_start(text_data, pos, text_va)
            if func_start is not None:
                print(f"    Function prologue at offset 0x{func_start:x} (VA 0x{text_va + func_start:x})")
                disassemble_region(text_data, func_start, 200, text_va)
            else:
                print(f"    No prologue found nearby")
                disassemble_region(text_data, max(0, pos - 64), 200, text_va)
            pos += 1
    
    # Also search for function table entries - look for arrays of function pointers
    print(f"\n🔍 Searching for function pointer tables in __DATA sections...")
    
    # __DATA_CONST.__const at fileoff 0x18000, size 0x7b00
    dataconst_offset = 0x18000
    dataconst_size = 0x7b00
    dataconst_data = data[dataconst_offset:dataconst_offset + dataconst_size]
    
    # Look for function pointer patterns (addresses in kernel space)
    kernel_base = 0xfffffff027098000  # SPTM __TEXT_EXEC base
    for i in range(0, len(dataconst_data) - 8, 8):
        ptr = struct.unpack('<Q', dataconst_data[i:i+8])[0]
        # Check if pointer points into __TEXT_EXEC
        if kernel_base <= ptr < kernel_base + 0x100000:
            # Could be a function pointer
            offset = ptr - kernel_base
            if 0 <= offset < len(text_data):
                # Check if it's a function prologue
                word = struct.unpack('<I', text_data[offset:offset+4])[0]
                if word == 0xa9bf7bfd:  # stp x29, x30, [sp, #-0x10]!
                    print(f"  Function pointer at __DATA_CONST offset 0x{i:x}: 0x{ptr:x} -> code offset 0x{offset:x}")
                    disassemble_region(text_data, offset, 100, kernel_base)
    
    # Search for PAC-related instructions in text section
    print(f"\n🔐 Searching for PAC instructions in code...")
    pac_count = 0
    for i in range(0, len(text_data) - 4, 4):
        word = struct.unpack('<I', text_data[i:i+4])[0]
        if (word & 0x1f000000) == 0x1f000000:
            op = (word >> 16) & 0x1f
            if op in [0, 3, 4, 7]:  # pacia, pacib, pacda, pacga
                pac_count += 1
                if pac_count <= 20:
                    print(f"  PAC at offset 0x{i:x} (VA 0x{kernel_base + i:x}): 0x{word:08x} op={op}")
    print(f"  Total PAC instructions: {pac_count}")
    
    # Search for specific SPTM function IDs in data sections
    print(f"\n🔍 Searching for SPTM function table in data...")
    for i in range(0, len(dataconst_data) - 8, 8):
        ptr = struct.unpack('<Q', dataconst_data[i:i+8])[0]
        # Look for pointers to the function name strings
        if 0x27000000 <= ptr < 0x27100000:  # Points into __TEXT area
            offset = ptr - 0xfffffff027000000
            if 0 <= offset < len(data):
                # Check if it points to a SPTM_FUNCTIONID_ string
                context = data[offset:offset+32]
                if b'SPTM_FUNCTIONID_' in context:
                    print(f"  Function table entry at 0x{i:x}: ptr=0x{ptr:x} -> '{context[:32].decode(errors='ignore')}'")

if __name__ == '__main__':
    main()