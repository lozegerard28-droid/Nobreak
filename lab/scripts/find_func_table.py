#!/usr/bin/env python3
"""
Find the SPTM function pointer table - try different formats and locations.
"""

import struct
import sys
from pathlib import Path

# Add lab directory to path for config import
sys.path.insert(0, str(Path(__file__).parent.parent))
from config import SPTM_BIN

def disassemble_region_local(code_data, start_offset, length=200, base_va=0xfffffff027098000):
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

def print_table(data, table_off, count, text_base):
    """Print function pointer table."""
    table_data = data[table_off:table_off + count * 8]
    func_ids = [
        'LOCKDOWN', 'RETYPE', 'MAP_PAGE', 'MAP_TABLE', 'UNMAP_TABLE',
        'UPDATE_REGION', 'UPDATE_DISJOINT', 'UNMAP_REGION', 'UNMAP_DISJOINT',
        'CONFIGURE_SHAREDREGION', 'NEST_REGION', 'UNNEST_REGION',
        'CONFIGURE_ROOT', 'SWITCH_ROOT', 'REGISTER_CPU', 'FIXUPS_COMPLETE',
        'SIGN_USER_POINTER', 'AUTH_USER_POINTER', 'REGISTER_EXC_RETURN',
        'CPU_ID', 'SLIDE_REGION', 'UPDATE_DISJOINT_MULTIPAGE',
        'GUEST_VA_TO_IPA', 'GUEST_STAGE1_TLBOP', 'GUEST_STAGE2_TLBOP',
        'GUEST_DISPATCH', 'GUEST_EXIT', 'HIB_BEGIN',
        'HIB_VERIFY_HASH_NON_WIRED', 'HIB_FINALIZE_NON_WIRED',
        'IOFILTER_PROTECTED_WRITE', 'SET_SHARED_REGION',
        'BATCH_SIGN_USER_POINTER', 'SURT_ALLOC', 'SURT_FREE',
        'CONDEMN_LEAF_TABLE', 'UNCONDEMN_LEAF_TABLE',
        'SPTM_SERIAL_PUTC', 'SPTM_SERIAL_DISABLE', 'OUTPUT_AREA',
        'REMAP_REGION_RNX'
    ]
    
    print(f"  Function Pointer Table at file offset 0x{table_off:x}:")
    for j in range(count):
        ptr = struct.unpack('<Q', data[table_off + j * 8:table_off + j * 8 + 8])[0]
        offset = ptr - 0xfffffff027098000
        name = func_ids[j] if j < len(func_ids) else f"UNKNOWN_{j}"
        marker = " 🎯" if 'REMAP' in name else ""
        print(f"    [{j:2d}] 0x{ptr:x} (code_off 0x{offset:x}) {name}{marker}")
    
    # Disassemble REMAP_REGION_RNX (index 40)
    if 40 < count:
        remap_ptr = struct.unpack('<Q', data[table_off + 40 * 8:table_off + 40 * 8 + 8])[0]
        remap_offset = remap_ptr - 0xfffffff027098000
        print(f"\n🎯 REMAP_REGION_RNX at 0x{remap_ptr:x} (code_off 0x{remap_offset:x})")
        
        text_data = data[0x94000:0x94000 + 0x5cdac]
        func_start = remap_offset
        for k in range(remap_offset, max(0, remap_offset - 32), -4):
            if k + 4 <= len(text_data):
                word = struct.unpack('<I', text_data[k:k+4])[0]
                if word == 0xa9bf7bfd:
                    func_start = k
                    break
        
        print(f"\n📝 REMAP_REGION_RNX Function Disassembly:")
        pc = func_start
        for _ in range(100):
            if pc + 4 > len(text_data):
                break
            word = struct.unpack('<I', text_data[pc:pc+4])[0]
            addr = 0xfffffff027098000 + pc
            decoded = decode_instruction(word, addr)
            if decoded:
                print(f"  0x{addr:x}: 0x{word:08x}  {decoded}")
            else:
                print(f"  0x{addr:x}: 0x{word:08x}")
            if word == 0xd65f03c0:  # ret
                break
            pc += 4

def decode_instruction(word, addr):
    if (word & 0x1f000000) == 0x1f000000:
        op = (word >> 16) & 0x1f
        if op == 0: return "pacia/autia"
        elif op == 3: return "pacib/autib"
        elif op == 4: return "pacda/autda"
        elif op == 7: return "pacga"
        return f"pac(op={op})"
    if (word & 0xfc000000) == 0x94000000:
        imm26 = word & 0x03ffffff
        return f"bl 0x{addr + (imm26 << 2):x}"
    if (word & 0xfc000000) == 0x14000000:
        imm26 = word & 0x03ffffff
        return f"b 0x{addr + (imm26 << 2):x}"
    if (word & 0xfffffc00) == 0xd61f0000:
        rn = (word >> 5) & 0x1f
        return f"br x{rn}"
    if (word & 0xfffffc00) == 0xd63f0000:
        rn = (word >> 5) & 0x1f
        return f"blr x{rn}"
    if (word & 0xfffffc00) == 0xd65f0000:
        return "ret"
    if (word & 0xff000000) == 0x54000000:
        cond = (word >> 24) & 0xf
        imm19 = (word >> 5) & 0x7ffff
        target = addr + (imm19 << 2)
        conds = ['eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al','nv']
        return f"b.{conds[cond]} 0x{target:x}"
    if (word & 0xff000000) == 0xb4000000:
        rn = word & 0x1f
        imm19 = (word >> 5) & 0x7ffff
        target = addr + (imm19 << 2)
        return f"cbz x{rn}, 0x{target:x}"
    if (word & 0xff000000) == 0xb5000000:
        rn = word & 0x1f
        imm19 = (word >> 5) & 0x7ffff
        target = addr + (imm19 << 2)
        return f"cbnz x{rn}, 0x{target:x}"
    if (word & 0x3b000000) in [0x18000000, 0x19000000, 0x38000000, 0x39000000]:
        return "ldr/str"
    if (word & 0x9f000000) == 0x90000000:
        return "adrp"
    if (word & 0x1f800000) == 0x12800000:
        return "movz"
    if (word & 0x1f800000) == 0x14800000:
        return "movn"
    if (word & 0x1f800000) == 0x16800000:
        return "movk"
    if word == 0xa9bf7bfd:
        return "stp x29, x30, [sp, #-0x10]!"
    if word == 0xa8c17bfd:
        return "ldp x29, x30, [sp], #0x10"
    return None

def main():
    sptm_path = SPTM_BIN
    
    with open(sptm_path, 'rb') as f:
        data = f.read()
    
    print("🔍 Comprehensive function table search")
    
    # Known layout
    text_base = 0xfffffff027098000
    text_end = 0xfffffff0270f8000
    
    # All data sections to search
    sections = [
        ('__TEXT.__cstring', 0x8b0, 0x15360),
        ('__TEXT.__const', 0x15c10, 0xa74),
        ('__TEXT.__binname', 0x16684, 0x40),
        ('__TEXT.__chain_starts', 0x166c4, 0x14),
        ('__TEXT_EXEC.__text', 0x94000, 0x5cdac),
        ('__TEXT_EXEC.__exc', 0xf4000, 0x2000),
        ('__DATA_CONST.__const', 0x18000, 0x7b00),
        ('__DATA_CONST.__late_const', 0x20000, 0x70840),
        ('__DATA.__data', 0xfc000, 0xf),
        ('__DATA.__auth_ptr', 0xfc010, 0x18),
        ('__DATA.__bss', 0xfc080, 0x5fa8),
        ('__DATA.__common', 0x102040, 0xb488),
        ('__BOOTDATA.__data', 0x110000, 0x18000),
        ('__LINKEDIT', 0x128000, 0x20),
    ]
    
    text_base = 0xfffffff027098000
    text_end = 0xfffffff0270f8000
    
    print("🔍 Searching ALL sections for function pointers to __TEXT_EXEC...")
    
    for name, off, size in sections:
        if off + size > len(data):
            continue
        section_data = data[off:off+size]
        
        # Search for 64-bit pointers into __TEXT_EXEC
        count = 0
        ptrs = []
        for i in range(0, len(section_data) - 8, 8):
            ptr = struct.unpack('<Q', section_data[i:i+8])[0]
            if text_base <= ptr < text_base + 0x100000:  # Within 1MB of text base
                offset = ptr - 0xfffffff027098000
                if 0 <= offset < 0x5cdac:
                    # Check if it's a function prologue
                    if offset + 4 <= 0x5cdac:
                        word = struct.unpack('<I', data[0x94000 + offset:0x94000 + offset + 4])[0]
                        if word == 0xa9bf7bfd:  # stp x29, x30, [sp, #-0x10]!
                            ptrs.append((off + i, ptr, offset))
        
        if ptrs:
            print(f"\n📍 {name}: {len(ptrs)} function pointers found")
            for off_in_sect, ptr, code_off in ptrs[:10]:
                print(f"  Section off 0x{off_in_sect:x} (file 0x{off + off_in_sect:x}) -> fn 0x{ptr:x} (code_off 0x{code_off:x})")
            if len(ptrs) > 10:
                print(f"  ... and {len(ptrs) - 10} more")
    
    # Now look for the specific function table - it should have 41 entries
    # The table might be an array of 64-bit values (function pointers)
    # or it could be 32-bit relative offsets
    
    print("\n🔍 Searching for 41-entry function table (various formats)...")
    
    for name, off, size in sections:
        if off + size > len(data):
            continue
        section_data = data[off:off+size]
        
        # Format 1: 64-bit absolute pointers (must be in DATA sections, not TEXT)
        if 'DATA' in name:
            for i in range(0, len(section_data) - 8 * 41, 8):
                valid = 0
                for j in range(41):
                    if i + j * 8 + 8 > len(section_data):
                        break
                    ptr = struct.unpack('<Q', section_data[i + j * 8:i + j * 8 + 8])[0]
                    if 0xfffffff027098000 <= ptr < 0xfffffff0270f8000:
                        offset = ptr - 0xfffffff027098000
                        if 0 <= offset < 0x5cdac:
                            word = struct.unpack('<I', data[0x94000 + offset:0x94000 + offset + 4])[0]
                            if word == 0xa9bf7bfd:
                                pass  # valid function
                            else:
                                break
                        else:
                            break
                    else:
                        break
                if valid == 41:
                    print(f"✅ Found 41-entry table in {name} at offset 0x{off + i:x} (64-bit absolute)")
                    print_table(data, off + i, 41, text_base)
                    return
        
        # Format 2: 32-bit relative offsets (only in DATA sections)
        if 'DATA' in name:
            for i in range(0, len(section_data) - 4 * 41, 4):
                valid = 0
                for j in range(41):
                    if i + j * 4 + 4 > len(section_data):
                        break
                    rel = struct.unpack('<I', section_data[i + j * 4:i + j * 4 + 4])[0]
                    ptr = 0xfffffff027098000 + rel  # Relative to text base
                    if 0xfffffff027098000 <= ptr < 0xfffffff0270f8000:
                        offset = ptr - 0xfffffff027098000
                        if 0 <= offset < 0x5cdac:
                            word = struct.unpack('<I', data[0x94000 + offset:0x94000 + offset + 4])[0]
                            if word == 0xa9bf7bfd:
                                pass
                            else:
                                break
                        else:
                            break
                    else:
                        break
                if valid == 41:
                    print(f"✅ Found 41-entry table in {name} at offset 0x{off + i:x} (32-bit relative to text base)")
                    return
        
        # Format 3: 32-bit relative to section start (DATA only)
        if 'DATA' in name:
            for i in range(0, len(section_data) - 4 * 41, 4):
                valid = 0
                for j in range(41):
                    if i + j * 4 + 4 > len(section_data):
                        break
                    rel = struct.unpack('<I', section_data[i + j * 4:i + j * 4 + 4])[0]
                    # Try different bases
                    for base in [0xfffffff027098000, 0xfffffff027000000, 0]:
                        ptr = base + rel
                        if 0xfffffff027098000 <= ptr < 0xfffffff0270f8000:
                            offset = ptr - 0xfffffff027098000
                            if 0 <= offset < 0x5cdac:
                                word = struct.unpack('<I', data[0x94000 + offset:0x94000 + offset + 4])[0]
                                if word == 0xa9bf7bfd:
                                    valid += 1
                                    break
                    else:
                        break
                if valid == 41:
                    print(f"✅ Found 41-entry table in {name} at offset 0x{off + i:x} (32-bit relative)")
                    return
        
        # Format 4: 64-bit pointers with PAC encoding (DATA only)
        if 'DATA' in name:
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
                                    valid += 1
                                    break
                    else:
                        break
                if valid == 41:
                    print(f"✅ Found PAC'd 41-entry table in {name} at offset 0x{off + i:x}")
                    return
    
    print("\n🔍 Trying alternate approach: find dispatch table via code analysis...")
    
    # Look at the actual dispatch code - find where function IDs are used to index into a table
    text_data = data[0x94000:0x94000 + 0x5cdac]
    
    # Search for code patterns that look like table lookup:
    # ldr x0, [x1, x2, lsl #3]  -- load from table[x2]
    # or adrp + ldr with scaled index
    
    # Search for ldr with scaled index (table lookup pattern)
    # ldr xN, [xM, xK, lsl #3] = 0xf8400000 | (N) | (M<<5) | (K<<16) | (3<<22) | (1<<24)
    # This is complex - let's search for the dispatch function
    
    # Find the dispatch function by looking for code that uses SPTM_FUNCTIONID_ as index
    # The dispatch function likely does: table[function_id]()
    
    print("\n🔍 Searching for dispatch code patterns...")
    
    # Look for: ldr xN, [table_base, xID, lsl #3] ; blr xN
    # or: adrp xN, table_page ; ldr xN, [xN, table_offset] ; ldr xN, [xN, xID, lsl #3] ; blr xN
    
    for i in range(0, len(text_data) - 8, 4):
        word = struct.unpack('<I', text_data[i:i+4])[0]
        
        # Look for adrp (table page load)
        if (word & 0x9f000000) == 0x90000000:
            # Check next few instructions for ldr with scaled index
            for j in range(1, 10):
                if i + j * 4 + 4 > len(text_data):
                    break
                w2 = struct.unpack('<I', text_data[i + j * 4:i + j * 4 + 4])[0]
                # ldr with scaled register offset: ldr xN, [xM, xK, lsl #3]
                if (w2 & 0xffe00000) == 0xf8400000:
                    rn = (w2 >> 5) & 0x1f
                    rm = (w2 >> 16) & 0x1f
                    rt = w2 & 0x1f
                    print(f"  Table lookup at 0x{i:x}: adrp + ldr x{rt}, [x{rn}, x{rm}, lsl #3]")
                    # Disassemble around here
                    disassemble_region_local(text_data, max(0, i - 16), 80, 0xfffffff027098000)
                    break
    
    # Also search for the specific function pointer for REMAP_REGION_RNX (index 40)
    # by looking at the function table if we can find it
    print("\n🔍 Searching for function table via known function pointers...")
    
    # We know some function names and can find their code by searching for unique strings
    # For example, SPTM_FUNCTIONID_LOCKDOWN (index 0) should be the first entry
    
    # Let's look at the __DATA section more carefully for the auth_ptr section
    auth_ptr_off = 0xfc010
    auth_ptr_size = 0x18
    auth_ptr_data = data[auth_ptr_off:auth_ptr_off + auth_ptr_size]
    print(f"\n__DATA.__auth_ptr: {auth_ptr_data.hex()}")
    
    # Also check the __DATA.__data section
    data_off = 0xfc000
    data_section = data[data_off:data_off + 0x14000]
    print(f"__DATA.__data size: {len(data_section)}")
    
    # Look for any pointer arrays in __DATA
    for i in range(0, len(data_section) - 8, 8):
        ptr = struct.unpack('<Q', data_section[i:i+8])[0]
        if 0xfffffff027098000 <= ptr < 0xfffffff0270f8000:
            offset = ptr - 0xfffffff027098000
            if 0 <= offset < 0x5cdac:
                word = struct.unpack('<I', data[0x94000 + offset:0x94000 + offset + 4])[0]
                if word == 0xa9bf7bfd:
                    print(f"  Function pointer at __DATA off 0x{i:x}: 0x{ptr:x} (code_off 0x{offset:x})")

if __name__ == '__main__':
    main()