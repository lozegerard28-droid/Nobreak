#!/usr/bin/env python3
"""Parse two Apple kernelcache filesets and diff their entries (segments, hashes, strings).

Usage: python3 parse_fileset.py <kernel_old.bin> <kernel_new.bin> <outdir>
Outputs: entries_old.json, entries_new.json, entries_diff.tsv, strings_diff.json
"""
import hashlib
import json
import os
import re
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
LC_FUNCTION_STARTS = 0x26
LC_UUID = 0x1B
LC_SYMTAB = 0x2
LC_DYLD_INFO_ONLY = 0x80000022
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034

STR_RE = re.compile(rb"[\x20-\x7e]{5,}")


def cstr(data, off):
    end = data.find(b"\0", off)
    return data[off:end].decode("utf-8", "replace")


def uleb128(data, off, end=None):
    result = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, off
        shift += 7
        if end is not None and off >= end:
            return result, off


def parse_macho(data, base, want_strings=False):
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, res = struct.unpack_from(
        "<IIIIIIII", data, base
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"bad magic {magic:#x} at {base:#x}")
    off = base + 32
    segs = []
    entries = []
    uuid = None
    fstarts = None
    symtab = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            name = cstr(data, off + 8)
            # struct segment_command_64: cmd,cmdsize,segname[16],vmaddr,vmsize,fileoff,filesize,...
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            maxprot, initprot = struct.unpack_from("<ii", data, off + 56)
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            sects = []
            for i in range(nsects):
                so = off + 72 + i * 80
                sname = cstr(data, so)
                addr, size, offset = struct.unpack_from("<QQI", data, so + 32)
                sects.append((sname, addr, size, offset))
            segs.append(
                {
                    "name": name,
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "maxprot": maxprot,
                    "initprot": initprot,
                    "sects": sects,
                }
            )
        elif cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, eid_off, _r = struct.unpack_from("<QQII", data, off + 8)
            entries.append((cstr(data, off + eid_off), vmaddr, fileoff))
        elif cmd == LC_FUNCTION_STARTS:
            doff, dsize = struct.unpack_from("<II", data, off + 8)
            fstarts = (doff, dsize)
        elif cmd == LC_UUID:
            uuid = data[off + 8 : off + 24].hex()
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from("<IIII", data, off + 8)
        off += cmdsize

    # In a fileset, LC_FUNCTION_STARTS deltas are relative to the entry's __TEXT vmaddr
    # (checked against `ipsw macho info -t com.apple.kernel -f`: first start == __TEXT_EXEC vmaddr).
    text_exec_base = None
    for s in segs:
        if s["name"] == "__TEXT":
            text_exec_base = s["vmaddr"]
            break
    if text_exec_base is None:
        for s in segs:
            if s["name"] == "__TEXT_EXEC":
                text_exec_base = s["vmaddr"]
                break

    # function starts (offsets are relative to __TEXT_EXEC / first executable segment)
    funcs = []
    if fstarts and fstarts[1] > 0 and text_exec_base is not None:
        doff, dsize = fstarts
        p = doff
        end = doff + dsize
        cur = 0
        while p < end:
            delta, p = uleb128(data, p, end)
            if delta == 0:
                break
            cur += delta
            funcs.append(text_exec_base + cur)

    return {
        "uuid": uuid,
        "segs": segs,
        "entries": entries,
        "func_starts": funcs,
        "symtab": symtab,
        "text_exec_base": text_exec_base,
    }


def extract_strings(chunks):
    out = set()
    for chunk in chunks:
        for m in STR_RE.finditer(chunk):
            out.add(m.group().decode("ascii"))
    return out


def analyse_entry(data, base):
    info = parse_macho(data, base)
    segs = info["segs"]
    own = [s for s in segs if s["name"] != "__LINKEDIT" and s["filesize"] > 0]
    content = [data[s["fileoff"] : s["fileoff"] + s["filesize"]] for s in own]
    exe_chunks = [
        data[s["fileoff"] : s["fileoff"] + s["filesize"]]
        for s in own
        if s["initprot"] & 4
    ]
    data_chunks = [
        data[s["fileoff"] : s["fileoff"] + s["filesize"]]
        for s in own
        if not (s["initprot"] & 4)
    ]
    info2 = {
        "uuid": info["uuid"],
        "total_size": sum(len(c) for c in content),
        "sha256_all": hashlib.sha256(b"".join(content)).hexdigest(),
        "sha256_text": hashlib.sha256(b"".join(exe_chunks)).hexdigest(),
        "n_funcs": len(info["func_starts"]),
        "segs": [s["name"] for s in segs],
        "symtab": info["symtab"],
    }
    strings = set()
    for chunk in data_chunks:
        for m in STR_RE.finditer(chunk):
            strings.add(m.group().decode("ascii"))
    return info2, strings, info


def main():
    old_path, new_path, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(outdir, exist_ok=True)
    data_old = open(old_path, "rb").read()
    data_new = open(new_path, "rb").read()
    top_old = parse_macho(data_old, 0)
    top_new = parse_macho(data_new, 0)
    names_old = [e[0] for e in top_old["entries"]]
    names_new = [e[0] for e in top_new["entries"]]
    only_old = sorted(set(names_old) - set(names_new))
    only_new = sorted(set(names_new) - set(names_old))
    common = sorted(set(names_old) & set(names_new), key=lambda n: names_old.index(n))
    print(f"entries old={len(names_old)} new={len(names_new)} common={len(common)}")
    print("only old:", only_old)
    print("only new:", only_new)
    print(f"UUID old={top_old['uuid']} new={top_new['uuid']}")

    old_map = {n: fo for n, _, fo in top_old["entries"]}
    new_map = {n: fo for n, _, fo in top_new["entries"]}
    results = {"old": {}, "new": {}, "only_old": only_old, "only_new": only_new}
    strings_diff = {}
    rows = []
    for i, name in enumerate(common):
        a_info, a_str, a_full = analyse_entry(data_old, old_map[name])
        b_info, b_str, b_full = analyse_entry(data_new, new_map[name])
        results["old"][name] = a_info
        results["new"][name] = b_info
        added = sorted(b_str - a_str)
        removed = sorted(a_str - b_str)
        changed = a_info["sha256_all"] != b_info["sha256_all"]
        if changed:
            strings_diff[name] = {"added": added, "removed": removed}
        rows.append(
            {
                "name": name,
                "changed": changed,
                "text_changed": a_info["sha256_text"] != b_info["sha256_text"],
                "size_old": a_info["total_size"],
                "size_new": b_info["total_size"],
                "nfuncs_old": a_info["n_funcs"],
                "nfuncs_new": b_info["n_funcs"],
                "str_added": len(added),
                "str_removed": len(removed),
                "uuid_old": a_info["uuid"],
                "uuid_new": b_info["uuid"],
            }
        )
        if i % 25 == 0:
            print(f"  {i}/{len(common)} {name}", flush=True)

    with open(os.path.join(outdir, "entries_old.json"), "w") as f:
        json.dump(results["old"], f, indent=1)
    with open(os.path.join(outdir, "entries_new.json"), "w") as f:
        json.dump(results["new"], f, indent=1)
    with open(os.path.join(outdir, "strings_diff.json"), "w") as f:
        json.dump(strings_diff, f, indent=1, ensure_ascii=False)
    with open(os.path.join(outdir, "entries_diff.tsv"), "w") as f:
        f.write(
            "name\tchanged\ttext_changed\tsize_old\tsize_new\tdsize\tnfuncs_old\tnfuncs_new\tstr_added\tstr_removed\tuuid_old\tuuid_new\n"
        )
        for r in rows:
            f.write(
                f"{r['name']}\t{r['changed']}\t{r['text_changed']}\t{r['size_old']}\t{r['size_new']}\t"
                f"{r['size_new']-r['size_old']}\t{r['nfuncs_old']}\t{r['nfuncs_new']}\t{r['str_added']}\t"
                f"{r['str_removed']}\t{r['uuid_old']}\t{r['uuid_new']}\n"
            )
    changed = [r for r in rows if r["changed"]]
    print(f"changed entries: {len(changed)} / {len(common)}; text changed: {sum(1 for r in rows if r['text_changed'])}")
    for r in sorted(changed, key=lambda r: -(r["str_added"] + r["str_removed"]))[:60]:
        print(
            f"{r['name']:60s} dsize={r['size_new']-r['size_old']:+7d} funcs {r['nfuncs_old']}->{r['nfuncs_new']} "
            f"str +{r['str_added']} -{r['str_removed']} text_chg={r['text_changed']}"
        )


if __name__ == "__main__":
    main()
