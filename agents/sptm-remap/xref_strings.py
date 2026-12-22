import struct, sys

BASE = 0xfffffff027004000
SECTIONS = [
 ('__TEXT.__cstring', 0x8b0, 0x15360),
 ('__TEXT.__const', 0x15c10, 0xa74),
 ('__TEXT.__binname', 0x16684, 0x40),
 ('__TEXT.__chain_starts', 0x166c4, 0x14),
 ('__TEXT_EXEC.__text', 0x94000, 0x5cdac),
 ('__TEXT_EXEC.__exc', 0xf4000, 0x2000),
 ('__DATA_CONST.__const', 0x18000, 0x7b00),
 ('__LATE_CONST.__late_const', 0x20000, 0x70840),
 ('__DATA.__data', 0xfc000, 0xf),
 ('__DATA.__auth_ptr', 0xfc010, 0x18),
 ('__DATA.__common', 0x102040, 0xb488),
 ('__BOOTDATA.__data', 0x110000, 0x18000),
]

def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits-1)) else v

def scan(path):
    d = open(path, 'rb').read()
    cstr_off, cstr_sz = 0x8b0, 0x15360
    targets = {}
    for name in [b'sptm_remap_region_rnx', b'sptm_prepare_region_for_remapping', b'SPTM_FUNCTIONID_REMAP_REGION_RNX']:
        i = d.find(name, cstr_off, cstr_off + cstr_sz)
        if i >= 0: targets[name.decode()] = BASE + i
    print('==', path)
    for k,v in targets.items(): print('  string', k, hex(v), 'file', hex(v-BASE))
    tvals = set(targets.values())
    # 8-byte absolute pointers in all sections
    for sname, off, sz in SECTIONS:
        if 'TEXT' in sname and 'cstring' not in sname: pass
        blob = d[off:off+sz]
        for i in range(0, len(blob)-8+1, 8):
            v = struct.unpack_from('<Q', blob, i)[0]
            if v in tvals:
                print(f'  PTR64 {sname}+0x{i:x} (file 0x{off+i:x} VA 0x{BASE+off+i:x}) -> {hex(v)}')
    # code scan
    text_off, text_sz = 0x94000, 0x5cdac
    code = d[text_off:text_off+text_sz]
    n = len(code)//4
    words = struct.unpack('<%dI' % n, code[:n*4])
    hits = []
    for i, w in enumerate(words):
        pc = BASE + text_off + i*4
        # ADRP
        if (w & 0x9f000000) == 0x90000000:
            rd = w & 0x1f
            imm = ((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3)
            page = (pc & ~0xfff) + (sx(imm, 21) << 12)
            for j in range(i+1, min(i+12, n)):
                w2 = words[j]
                pc2 = BASE + text_off + j*4
                # ADD (immediate), 64-bit, Rn == rd
                if (w2 & 0xff800000) == 0x91000000:
                    rn = (w2 >> 5) & 0x1f
                    if rn == rd:
                        imm12 = (w2 >> 10) & 0xfff
                        sh = (w2 >> 22) & 1
                        tgt = page + (imm12 << (12*sh))
                        if tgt in tvals:
                            hits.append((pc, 'ADRP+ADD', i, j, tgt, (w2 & 0x1f)))
                # ADRP + LDR Xd, [Xn, #imm]
                if (w2 & 0xffc00000) == 0xf9400000:
                    rn = (w2 >> 5) & 0x1f
                    if rn == rd:
                        imm12 = ((w2 >> 10) & 0xfff) * 8
                        addr = page + imm12
                        fo = addr - BASE
                        if 0 <= fo <= len(d)-8:
                            v = struct.unpack_from('<Q', d, fo)[0]
                            if v in tvals:
                                hits.append((pc, 'ADRP+LDR(ptr)', i, j, v, (w2 & 0x1f)))
                # ADRP + STR/STP? skip
                # break tracking on overwrite of rd
                if (w2 & 0x1f) == rd and ((w2 >> 24) & 0x1f) in (0x11, 0x10, 0x12, 0x14, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d):
                    pass
        # ADR
        if (w & 0x9f000000) == 0x10000000:
            imm = ((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3)
            tgt = pc + sx(imm, 21)
            if tgt in tvals:
                hits.append((pc, 'ADR', i, i, tgt, (w & 0x1f)))
        # LDR literal 64-bit
        if (w & 0xff000000) == 0x58000000:
            rt = w & 0x1f
            imm = sx((w >> 5) & 0x7ffff, 19) << 2
            la = pc + imm
            fo = la - BASE
            if 0 <= fo <= len(d)-8:
                v = struct.unpack_from('<Q', d, fo)[0]
                if v in tvals:
                    hits.append((pc, 'LDR-literal', i, i, v, rt))
    names = {v:k for k,v in targets.items()}
    seen=set()
    for h in hits:
        key=(h[0],h[2],h[4])
        if key in seen: continue
        seen.add(key)
        print(f'  XREF pc=0x{h[0]:x} text_off=0x{h[0]-BASE-0x94000:x} {h[1]} insn#{h[2]}->#{h[3]} target={names.get(h[4],hex(h[4]))} reg=x{h[5]}')
    if not hits: print('  no xref found')
    return targets, hits

for t in sys.argv[1:]:
    scan(t)
