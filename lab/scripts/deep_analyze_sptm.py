#!/usr/bin/env python3
"""
Deep analysis of SPTM binary - find REMAP_REGION_RNX function and analyze for vulnerabilities.
"""

import struct
import sys
from pathlib import Path

# Add lab directory to path for config import
sys.path.insert(0, str(Path(__file__).parent.parent))
from config import SPTM_BIN

def main():
    sptm_path = SPTM_BIN
    
    with open(sptm_path, 'rb') as f:
        data = f.read()
    
    print("🔍 Deep SPTM Analysis - Finding REMAP_REGION_RNX function")
    
    # Known layout from Mach-O parsing:
    # __TEXT.__cstring: fileoff 0x8b0, size 0x15360
    # __TEXT_EXEC.__text: fileoff 0x94000, size 0x5cdac, VA 0xfffffff027098000
    # __DATA_CONST.__const: fileoff 0x18000, size 0x7b00
    # __DATA: fileoff 0xfc000, size 0x14000
    
    # 1. Parse the function ID string table in __TEXT.__cstring
    cstring_off = 0x8b0
    cstring_data = data[cstring_off:cstring_off + 0x15360]
    
    # Find all SPTM_FUNCTIONID_ strings and their positions
    print("📋 SPTM Function ID Strings:")
    func_ids = []
    pos = 0
    while True:
        pos = cstring_data.find(b'SPTM_FUNCTIONID_', pos)
        if pos == -1:
            break
        # Extract the full string (null-terminated)
        end = cstring_data.find(b'\x00', pos)
        if end != -1:
            func_name = cstring_data[pos:end].decode()
            func_ids.append((func_name, cstring_off + pos))
            print(f"  0x{cstring_off + pos:x}: {func_name}")
        pos += 1
    
    print(f"\nTotal function IDs: {len(func_ids)}")
    
    # 2. Find the function pointer table - it's likely in __DATA_CONST or __DATA
    # The table maps function ID index -> function pointer
    # Let's look at __DATA_CONST.__const (fileoff 0x18000, size 0x7b00)
    
    dataconst_off = 0x18000
    dataconst_data = data[dataconst_off:dataconst_off + 0x7b00]
    
    print("\n🔍 Scanning __DATA_CONST.__const for function pointer table...")
    
    # The table is likely an array of 64-bit pointers
    # Each pointer should point into __TEXT_EXEC.__text (0xfffffff027098000 - 0xfffffff0270f8000)
    text_base = 0xfffffff027098000
    text_end = 0xfffffff0270f8000
    
    candidates = []
    for i in range(0, len(dataconst_data) - 8, 8):
        ptr = struct.unpack('<Q', dataconst_data[i:i+8])[0]
        if text_base <= ptr < text_end:
            # This could be a function pointer
            offset = ptr - text_base
            candidates.append((dataconst_off + i, ptr, offset))
    
    print(f"Found {len(candidates)} potential function pointers in __DATA_CONST")
    
    # 3. Look for the function table that corresponds to the function ID strings
    # The table might be indexed by function ID enum value
    # Let's look for a contiguous array of function pointers
    
    print("\n🔍 Looking for contiguous function pointer arrays...")
    for i in range(0, len(dataconst_data) - 8, 8):
        # Check if we have a run of valid function pointers
        run_length = 0
        ptrs = []
        for j in range(i, min(i + 200, len(dataconst_data)), 8):
            if j + 8 > len(dataconst_data):
                break
            ptr = struct.unpack('<Q', dataconst_data[j:j+8])[0]
            if text_base <= ptr < text_end:
                run_length += 1
                ptrs.append((dataconst_off + j, ptr, ptr - text_base))
            else:
                break
        if run_length >= 10:  # At least 10 consecutive function pointers
            print(f"  Found run of {run_length} function pointers at __DATA_CONST offset 0x{i:x}:")
            for j, (off, ptr, code_off) in enumerate(ptrs[:5]):
                print(f"    [{j}] table_off=0x{off:x} -> fn=0x{ptr:x} (code_off=0x{code_off:x})")
            if run_length > 5:
                print(f"    ... and {run_length - 5} more")
    
    # 4. Now let's look at the __DATA section for function tables
    data_off = 0xfc000
    data_section = data[data_off:data_off + 0x14000]
    
    print("\n🔍 Scanning __DATA for function tables...")
    for i in range(0, len(data_section) - 8, 8):
        ptr = struct.unpack('<Q', data_section[i:i+8])[0]
        if text_base <= ptr < text_end:
            offset = ptr - text_base
            # Check if this points to a function prologue
            if offset + 4 <= 0x5cdac:
                word = struct.unpack('<I', data[0x94000 + offset:0x94000 + offset + 4])[0]
                if word == 0xa9bf7bfd:  # stp x29, x30, [sp, #-0x10]!
                    print(f"  Function pointer at __DATA offset 0x{i:x}: 0x{ptr:x} (code_off=0x{offset:x})")
    
    # 5. Now let's find the REMAP_REGION_RNX function specifically
    # We know the function ID string exists. We need to find its index in the enum,
    # then look up the function pointer in the table.
    
    # First, let's find the function ID enum order by looking at the string table order
    # The strings appear in a specific order - let's map them
    print("\n📋 Function ID Enum Order (from string table):")
    for idx, (name, pos) in enumerate(func_ids):
        print(f"  {idx}: {name}")
    
    # The function ID for REMAP_REGION_RNX is likely the position in this list
    remap_idx = None
    for idx, (name, pos) in enumerate(func_ids):
        if 'REMAP_REGION_RNX' in name:
            remap_idx = idx
            print(f"\n🎯 REMAP_REGION_RNX is at enum index {remap_idx}")
            break
    
    # 5. Now let's look at the function pointer table in __DATA_CONST more carefully
    # The table is likely at a specific offset. Let's search for the table that has
    # exactly len(func_ids) entries.
    
    print(f"\n🔍 Looking for function pointer table with {len(func_ids)} entries...")
    
    for i in range(0, len(dataconst_data) - 8 * len(func_ids), 8):
        # Check if this could be the table
        valid_count = 0
        for j in range(len(func_ids)):
            if i + j * 8 + 8 > len(dataconst_data):
                break
            ptr = struct.unpack('<Q', dataconst_data[i + j * 8:i + j * 8 + 8])[0]
            if text_base <= ptr < text_end:
                valid_count += 1
            else:
                break
        if valid_count == len(func_ids):
            print(f"  ✅ PERFECT MATCH at __DATA_CONST offset 0x{i:x} - {valid_count} valid function pointers!")
            print(f"  Table starts at file offset 0x{i:x}, VA would be computed from segment")
            
            # Dump the table
            print(f"\n  Function Pointer Table (index -> function pointer):")
            for j in range(len(func_ids)):
                ptr = struct.unpack('<Q', dataconst_data[i + j * 8:i + j * 8 + 8])[0]
                offset = ptr - text_base
                name = func_ids[j][0] if j < len(func_ids) else "UNKNOWN"
                marker = " 🎯" if j == remap_idx else ""
                print(f"    [{j:3d}] 0x{ptr:x} (code_off=0x{offset:x}) {name}{marker}")
            
            # Now disassemble the REMAP_REGION_RNX function!
            if remap_idx is not None:
                remap_ptr = struct.unpack('<Q', dataconst_data[i + remap_idx * 8:i + remap_idx * 8 + 8])[0]
                remap_offset = remap_ptr - text_base
                print(f"\n🎯 REMAP_REGION_RNX function at 0x{remap_ptr:x} (code offset 0x{remap_offset:x})")
                
                # Disassemble the function
                text_data = data[0x94000:0x94000 + 0x5cdac]
                if remap_offset + 4 <= len(text_data):
                    # Find function prologue
                    func_start = remap_offset
                    # Search backwards for prologue
                    for k in range(remap_offset, max(0, remap_offset - 32), -4):
                        if k + 4 <= len(text_data):
                            word = struct.unpack('<I', text_data[k:k+4])[0]
                            if word == 0xa9bf7bfd:  # stp x29, x30, [sp, #-0x10]!
                                func_start = k
                                break
                    
                    print(f"\n📝 REMAP_REGION_RNX Function Disassembly (start at 0x{func_start:x}):")
                    disassemble_function(text_data, func_start, text_base + 0x94000)
            
            break
        elif valid_count > len(func_ids) // 2:
            print(f"  Partial match at 0x{i:x}: {valid_count}/{len(func_ids)} valid")

def disassemble_function(code_data, start_offset, base_va, max_instructions=100):
    """Disassemble a function starting at start_offset."""
    pc = start_offset
    instructions = 0
    
    # Simple ARM64 decoder for key patterns
    while instructions < max_instructions and pc + 4 <= len(code_data):
        word = struct.unpack('<I', code_data[pc:pc+4])[0]
        addr = base_va + pc
        
        # Decode instruction
        decoded = decode_instruction(word, addr)
        if decoded:
            print(f"  0x{addr:x}: 0x{word:08x}  {decoded}")
        else:
            print(f"  0x{addr:x}: 0x{word:08x}  .word 0x{word:08x}")
        
        # Check for return
        if word == 0xd65f03c0:  # ret
            print(f"  0x{addr + 4:x}: (function end)")
            break
        
        # Check for unconditional branch that might be tail call or exit
        if (word & 0xfc000000) == 0x14000000:  # b
            imm26 = word & 0x03ffffff
            target = addr + (imm26 << 2)
            if target < addr:  # backward branch = loop
                pass
            else:  # forward branch = likely function exit or tail call
                pass
        
        pc += 4
        instructions += 1
    
    print(f"  Total instructions: {instructions}")

def decode_instruction(word, addr):
    """Decode ARM64 instruction to string."""
    # PAC instructions
    if (word & 0x1f000000) == 0x1f000000:
        op = (word >> 16) & 0x1f
        if op == 0:
            return "pacia/autia"
        elif op == 3:
            return "pacib/autib"
        elif op == 4:
            return "pacda/autda"
        elif op == 7:
            return "pacga"
        return f"pac(op={op})"
    
    # Branch instructions
    if (word & 0xfc000000) == 0x94000000:  # bl
        imm26 = word & 0x03ffffff
        target = addr + (imm26 << 2)
        return f"bl 0x{target:x}"
    if (word & 0xfc000000) == 0x14000000:  # b
        imm26 = word & 0x03ffffff
        target = addr + (imm26 << 2)
        return f"b 0x{target:x}"
    if (word & 0xfffffc00) == 0xd61f0000:  # br
        rn = (word >> 5) & 0x1f
        return f"br x{rn}"
    if (word & 0xfffffc00) == 0xd63f0000:  # blr
        rn = (word >> 5) & 0x1f
        return f"blr x{rn}"
    if (word & 0xfffffc00) == 0xd65f0000:  # ret
        return "ret"
    
    # Conditional branch
    if (word & 0xff000000) == 0x54000000:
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
    if (word & 0x3b000000) in [0x18000000, 0x19000000, 0x38000000, 0x39000000]:
        return "ldr/str"
    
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
    
    # Function prologue/epilogue
    if word == 0xa9bf7bfd:
        return "stp x29, x30, [sp, #-0x10]!"
    if word == 0xa8c17bfd:
        return "ldp x29, x30, [sp], #0x10"
    
    return None

if __name__ == '__main__':
    main()