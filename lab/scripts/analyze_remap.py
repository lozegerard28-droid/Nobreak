#!/usr/bin/env python3
"""
Focused analysis of REMAP_REGION_RNX function in SPTM.
"""

import struct
import sys
from pathlib import Path

# Add lab directory to path for config import
sys.path.insert(0, str(Path(__file__).parent.parent))
from config import SPTM_BIN

def decode_instruction(word, addr):
    """Decode ARM64 instruction."""
    # PAC instructions
    if (word & 0x1f000000) == 0x1f000000:
        op = (word >> 16) & 0x1f
        if op == 0: return "pacia/autia"
        elif op == 3: return "pacib/autib"
        elif op == 4: return "pacda/autda"
        elif op == 7: return "pacga"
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

def disassemble_region(code_data, start_offset, length=200, base_va=0xfffffff027098000):
    """Disassemble a region of code."""
    print(f"\n  Disassembly at file offset 0x{start_offset:x} (VA 0x{base_va + start_offset:x}):")
    for i in range(0, min(length, len(code_data) - start_offset), 4):
        if start_offset + i + 4 > len(code_data):
            break
        word = struct.unpack('<I', code_data[start_offset + i:start_offset + i + 4])[0]
        addr = base_va + start_offset + i
        decoded = decode_instruction(word, addr)
        if decoded:
            print(f"    0x{addr:x}: 0x{word:08x}  {decoded}")
        else:
            print(f"    0x{addr:x}: 0x{word:08x}  .word 0x{word:08x}")

def main():
    sptm_path = SPTM_BIN
    
    with open(sptm_path, 'rb') as f:
        data = f.read()
    
    print("🎯 Focused REMAP_REGION_RNX Analysis")
    
    # Known layout
    text_base = 0xfffffff027098000
    text_off = 0x94000
    text_size = 0x5cdac
    text_data = data[text_off:text_off + text_size]
    
    # The dispatch code uses: adrp + ldr xN, [x29, xK, lsl #3]
    # x29 = frame pointer = points to stack frame containing function table
    # The table is likely on the stack or in a global pointed by x29
    
    # Let's look at the dispatch function more carefully
    # Search for the main dispatch function that uses SPTM_FUNCTIONID_ as index
    
    # The function ID enum has REMAP_REGION_RNX at index 40
    # We need to find where function ID 40 is used to call the function
    
    # Look for the specific dispatch code that handles REMAP_REGION_RNX
    # Search for code that loads function pointer from table using index 40
    
    print("🔍 Searching for REMAP_REGION_RNX specific dispatch code...")
    
    # Look for the constant 40 being used as index
    # movz xN, #40 or mov xN, #40
    for i in range(0, len(text_data) - 4, 4):
        word = struct.unpack('<I', text_data[i:i+4])[0]
        # movz xN, #40 (with shift) or mov xN, #40
        # movz xN, #imm16: 0xd2800000 | (rd) | (imm16<<5) | (shift<<21)
        # For #40: imm16=40, shift=0 -> 0xd2800000 | 40<<5 = 0xd2800000 | 0x500 = 0xd2800500
        if word in [0xd2800500, 0xd2800501, 0xd2800502, 0xd2800503, 
                    0xd2800504, 0xd2800505, 0xd2800506, 0xd2800507,
                    0xd2800508, 0xd2800509, 0xd280050a, 0xd280050b,
                    0xd280050c, 0xd280050d, 0xd280050e, 0xd280050f,
                    0xd2800510, 0xd2800511, 0xd2800511, 0xd2800512,
                    0xd2800513, 0xd2800514, 0xd2800515, 0xd2800516,
                    0xd2800517, 0xd2800518, 0xd2800519, 0xd280051a,
                    0xd280051b, 0xd280051c, 0xd280051d, 0xd280051e,
                    0xd280051f]:
            print(f"  movz #40 at offset 0x{i:x} (VA 0x{0xfffffff027098000 + i:x})")
            disassemble_region(text_data, max(0, i - 32), 100)
    
    # Also search for the dispatch function that uses the function table
    # The dispatch function likely has a pattern like:
    # adrp xN, table_page
    # ldr xN, [xN, #offset]
    # ldr xN, [xN, xID, lsl #3]
    # blr xN
    
    # Let's search for the function that does the table lookup with cbz check
    # We saw: cbz x3, ... then ldr x3, [x29, x26, lsl #3] ; blr x3
    
    print("\n🔍 Analyzing the dispatch function at 0x152cc...")
    
    text_data = data[0x94000:0x94000 + 0x5cdac]
    
    # Disassemble the dispatch function more completely
    # The table lookup at 0x152cc uses x26 as index, x29 as table base
    # Let's trace back to find the function entry
    
    # Find function prologue before 0x152cc
    func_start = None
    for i in range(0x152cc, max(0, 0x152cc - 200), -4):
        if i + 4 <= len(text_data):
            word = struct.unpack('<I', text_data[i:i+4])[0]
            if word == 0xa9bf7bfd:  # stp x29, x30, [sp, #-0x10]!
                func_start = i
                break
    
    if func_start:
        print(f"\n📍 Dispatch function starts at offset 0x{func_start:x}")
        disassemble_region(text_data, func_start, 400)
    else:
        print("  Could not find function prologue, disassembling from 0x15200")
        disassemble_region(text_data, 0x15200, 300)
    
    # Now let's find the actual function table
    # The table base is in x29 (frame pointer) at dispatch time
    # This suggests the table is on the stack or in a global variable
    # Let's search for the global function table in DATA sections
    
    print("\n🔍 Searching for global function pointer table in DATA sections...")
    
    sptm_path = Path('/home/martin/Jailbreak_13Pro/data/sptm.bin')
    with open(sptm_path, 'rb') as f:
        data = f.read()
    
    text_base = 0xfffffff027098000
    text_end = 0xfffffff0270f8000
    
    # Check __DATA_CONST.__late_const (largest data section)
    late_const_off = 0x20000
    late_const_size = 0x70840
    late_const_data = data[late_const_off:late_const_off + late_const_size]
    
    print(f"\n🔍 Scanning __DATA_CONST.__late_const ({len(late_const_data)} bytes)...")
    
    # Search for function pointer arrays (41 entries)
    for i in range(0, len(late_const_data) - 8 * 41, 8):
        valid = 0
        ptrs = []
        for j in range(41):
            if i + j * 8 + 8 > len(late_const_data):
                break
            ptr = struct.unpack('<Q', late_const_data[i + j * 8:i + j * 8 + 8])[0]
            if 0xfffffff027098000 <= ptr < 0xfffffff0270f8000:
                offset = ptr - 0xfffffff027098000
                if 0 <= offset < 0x5cdac:
                    word = struct.unpack('<I', data[0x94000 + offset:0x94000 + offset + 4])[0]
                    if word == 0xa9bf7bfd:
                        valid += 1
                        ptrs.append((j, ptr, offset))
                    else:
                        break
                else:
                    break
        if valid == 41:
            print(f"✅ Found 41-entry table at __DATA_CONST.__late_const offset 0x{i:x}!")
            print(f"  Table starts at file offset 0x{0x20000 + i:x}")
            for idx, ptr, code_off in ptrs:
                marker = " 🎯" if idx == 40 else ""
                print(f"  [{idx:2d}] 0x{ptr:x} (code_off 0x{ptr - 0xfffffff027098000:x}){marker}")
            
            # Disassemble REMAP_REGION_RNX (index 40)
            remap_ptr = struct.unpack('<Q', late_const_data[i + 40 * 8:i + 40 * 8 + 8])[0]
            remap_offset = remap_ptr - 0xfffffff027098000
            print(f"\n🎯 REMAP_REGION_RNX at 0x{remap_ptr:x} (code offset 0x{remap_offset:x})")
            
            text_data = data[0x94000:0x94000 + 0x5cdac]
            func_start = remap_offset
            for k in range(remap_offset, max(0, remap_offset - 32), -4):
                if k + 4 <= len(text_data):
                    word = struct.unpack('<I', text_data[k:k+4])[0]
                    if word == 0xa9bf7bfd:
                        break
            
            print(f"\n📝 REMAP_REGION_RNX Function Disassembly (start at 0x{remap_offset:x}):")
            pc = remap_offset
            for _ in range(200):
                if pc + 4 > len(text_data):
                    break
                word = struct.unpack('<I', text_data[pc:pc+4])[0]
                addr = 0xfffffff027098000 + pc
                decoded = None
                
                # Decode
                if (word & 0x1f000000) == 0x1f000000:
                    op = (word >> 16) & 0x1f
                    if op == 0: decoded = "pacia/autia"
                    elif op == 3: decoded = "pacib/autib"
                    elif op == 4: decoded = "pacda/autda"
                    elif op == 7: decoded = "pacga"
                    else: decoded = f"pac(op={(word>>16)&0x1f})"
                elif (word & 0xfc000000) == 0x94000000:
                    imm26 = word & 0x03ffffff
                    decoded = f"bl 0x{0xfffffff027098000 + pc + (word & 0x03ffffff) * 4:x}"
                elif (word & 0xfc000000) == 0x14000000:
                    imm26 = word & 0x03ffffff
                    decoded = f"b 0x{0xfffffff027098000 + pc + (word & 0x03ffffff) * 4:x}"
                elif (word & 0xfffffc00) == 0xd61f0000:
                    rn = (word >> 5) & 0x1f
                    decoded = f"br x{(word>>5)&0x1f}"
                elif (word & 0xfffffc00) == 0xd63f0000:
                    decoded = f"blr x{(word>>5)&0x1f}"
                elif (word & 0xfffffc00) == 0xd65f0000:
                    decoded = "ret"
                elif (word & 0xff000000) == 0x54000000:
                    cond = (word >> 24) & 0xf
                    imm19 = (word >> 5) & 0x7ffff
                    target = 0xfffffff027098000 + pc + ((word >> 5) & 0x7ffff) * 4
                    conds = ['eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al','nv']
                    decoded = f"b.{['eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al','nv'][(word>>24)&0xf]} 0x{target:x}"
                elif (word & 0xff000000) == 0xb4000000:
                    decoded = f"cbz x{word&0x1f}, 0x{0xfffffff027098000 + pc + ((word>>5)&0x7ffff)*4:x}"
                elif (word & 0xff000000) == 0xb5000000:
                    decoded = f"cbnz x{word&0x1f}, 0x{0xfffffff027098000 + pc + ((word>>5)&0x7ffff)*4:x}"
                elif (word & 0x3b000000) in [0x18000000, 0x19000000, 0x38000000, 0x39000000]:
                    decoded = "ldr/str"
                elif (word & 0x9f000000) == 0x90000000:
                    decoded = "adrp"
                elif (word & 0x1f800000) == 0x12800000:
                    decoded = "movz"
                elif (word & 0x1f800000) == 0x14800000:
                    decoded = "movn"
                elif (word & 0x1f800000) == 0x16800000:
                    decoded = "movk"
                elif word == 0xa9bf7bfd:
                    decoded = "stp x29, x30, [sp, #-0x10]!"
                elif word == 0xa8c17bfd:
                    decoded = "ldp x29, x30, [sp], #0x10"
                
                if decoded:
                    print(f"  0x{0xfffffff027098000 + pc:x}: 0x{struct.unpack('<I', text_data[pc:pc+4])[0]:08x}  {decoded}")
                else:
                    print(f"  0x{0xfffffff027098000 + pc:x}: 0x{struct.unpack('<I', text_data[pc:pc+4])[0]:08x}")
                
                if word == 0xd65f03c0:
                    break
                pc += 4
            
            return
    
    print("  No 41-entry table found in __DATA_CONST.__late_const")
    
    # Try other sections
    print("\n🔍 Trying other data sections with PAC stripping...")
    
    sections_to_check = [
        ('__DATA_CONST.__const', 0x18000, 0x7b00),
        ('__DATA.__data', 0xfc000, 0x14000),
        ('__DATA.__auth_ptr', 0xfc010, 0x18),
        ('__DATA.__common', 0x102040, 0xb488),
        ('__BOOTDATA.__data', 0x110000, 0x18000),
    ]
    
    for name, off, size in sections_to_check:
        if off + size > len(data):
            continue
        section_data = data[off:off+size]
        
        # Try with PAC stripping
        for i in range(0, len(section_data) - 8 * 41, 8):
            valid = 0
            for j in range(41):
                if i + j * 8 + 8 > len(section_data):
                    break
                ptr = struct.unpack('<Q', section_data[i + j * 8:i + j * 8 + 8])[0]
                for pac_mask in [0xffff000000000000, 0xff00000000000000, 0xf000000000000000]:
                    stripped = ptr & ~pac_mask
                    if 0xfffffff027098000 <= stripped < 0xfffffff0270f8000:
                        offset = stripped - 0xfffffff027098000
                        if 0 <= offset < 0x5cdac:
                            word = struct.unpack('<I', data[0x94000 + offset:0x94000 + offset + 4])[0]
                            if word == 0xa9bf7bfd:
                                break
                else:
                    break
            if valid == 41:
                print(f"✅ Found PAC'd 41-entry table in {name} at offset 0x{off + i:x}")
                return

if __name__ == '__main__':
    main()