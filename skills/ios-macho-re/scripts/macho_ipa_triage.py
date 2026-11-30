#!/usr/bin/env python3
"""Cross-platform iOS IPA & Mach-O Triage Tool (FairPlay `cryptid`, ObjC/Swift, Frameworks).

Runs on Windows, Linux, and macOS using 100% Python stdlib (no `otool` required!).
Usage:
    python macho_ipa_triage.py Target.ipa [--json]
    python macho_ipa_triage.py TargetMachO [--json]
"""
import argparse
import json
import os
import plistlib
import struct
import zipfile

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


def parse_macho_bytes(buf, label="binary"):
    if len(buf) < 32:
        raise ValueError(f"Buffer too small for Mach-O: {label}")

    magic_be = struct.unpack_from(">I", buf, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_CIGAM):
        endian_fat = ">" if magic_be == FAT_MAGIC else "<"
        nfat = struct.unpack_from(f"{endian_fat}I", buf, 4)[0]
        slices = []
        for i in range(min(nfat, 8)):
            cputype, _, offset, size, _ = struct.unpack_from(f"{endian_fat}IIIII", buf, 8 + i * 20)
            if offset + size <= len(buf):
                slices.append(parse_macho_bytes(buf[offset : offset + size], f"{label}[slice_{i}]"))
        return slices[0] if len(slices) == 1 else {"fat_universal": True, "slices": slices}

    magic_le = struct.unpack_from("<I", buf, 0)[0]
    if magic_le not in (MH_MAGIC_64, MH_CIGAM_64):
        raise ValueError(f"Unsupported Mach-O magic {hex(magic_le)} in {label}")

    endian = "<" if magic_le == MH_MAGIC_64 else ">"
    _, cputype, _, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from(f"{endian}IIIIIIII", buf, 0)

    cryptid = None
    cryptsize = 0
    dylibs = []
    sections = []
    has_restrict = False

    pos = 32
    end_cmds = min(len(buf), 32 + sizeofcmds)
    for _ in range(ncmds):
        if pos + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", buf, pos)
        if cmdsize < 8 or pos + cmdsize > end_cmds:
            break

        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            _, _, cryptoff, cryptsize, cryptid = struct.unpack_from(f"{endian}IIIII", buf, pos)
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            str_off = struct.unpack_from(f"{endian}I", buf, pos + 8)[0]
            if pos + str_off < pos + cmdsize:
                raw = buf[pos + str_off : pos + cmdsize].split(b"\x00", 1)[0]
                dylibs.append(raw.decode("utf-8", errors="replace"))
        elif cmd == LC_SEGMENT_64:
            segname = buf[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if segname.upper() == "__RESTRICT":
                has_restrict = True
            nsects = struct.unpack_from(f"{endian}I", buf, pos + 64)[0]
            sect_pos = pos + 72
            for _s in range(min(nsects, 128)):
                if sect_pos + 80 > pos + cmdsize:
                    break
                sectname = buf[sect_pos : sect_pos + 16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sections.append(f"{segname},{sectname}")
                sect_pos += 80

        pos += cmdsize

    has_objc = any("__objc_" in s for s in sections)
    has_swift = any("__swift5_" in s for s in sections)

    return {
        "binary": label,
        "pie_enabled": bool(flags & 0x200000),
        "fairplay_cryptid": cryptid,
        "fairplay_encrypted": cryptid == 1,
        "cryptsize_bytes": cryptsize,
        "has_objc_metadata": has_objc,
        "has_swift_metadata": has_swift,
        "has_restrict_segment": has_restrict,
        "linked_dylibs": dylibs,
    }


def inspect_target(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            plist_candidates = [
                n for n in names if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
            ]
            if not plist_candidates:
                raise ValueError("No Payload/*.app/Info.plist found in IPA archive")

            plist_path = plist_candidates[0]
            app_dir = os.path.dirname(plist_path)
            info = plistlib.loads(zf.read(plist_path))
            exec_name = info.get("CFBundleExecutable", "")
            exec_entry = f"{app_dir}/{exec_name}"
            main_macho = parse_macho_bytes(zf.read(exec_entry), exec_entry)

            frameworks = [
                n.split("/Frameworks/")[1].split("/")[0]
                for n in names
                if f"{app_dir}/Frameworks/" in n and ".framework/" in n
            ]
            return {
                "type": "IPA Archive",
                "file": os.path.abspath(path),
                "bundle_id": info.get("CFBundleIdentifier"),
                "version": info.get("CFBundleShortVersionString"),
                "min_ios": info.get("MinimumOSVersion"),
                "executable": main_macho,
                "embedded_frameworks": sorted(set(frameworks)),
            }

    with open(path, "rb") as f:
        buf = f.read()
    return {
        "type": "Mach-O Binary",
        "file": os.path.abspath(path),
        "executable": parse_macho_bytes(buf, os.path.basename(path)),
    }


def main():
    parser = argparse.ArgumentParser(description="Inspect iOS IPA / Mach-O FairPlay cryptid and runtime metadata.")
    parser.add_argument("target", help="Path to .ipa or Mach-O binary")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    rep = inspect_target(args.target)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return

    exe = rep["executable"]
    print(f"=== iOS Triage Report ({rep['type']}): {os.path.basename(rep['file'])} ===")
    if rep["type"] == "IPA Archive":
        print(f"Bundle ID       : {rep['bundle_id']} (v{rep['version']}, min iOS {rep['min_ios']})")
        print(f"Frameworks      : {', '.join(rep['embedded_frameworks']) or 'None'}")
    print(f"FairPlay cryptid: {exe.get('fairplay_cryptid')} -> {'ENCRYPTED (STOP STATIC DECOMPILATION!)' if exe.get('fairplay_encrypted') else 'Decrypted (Ready for IDA/Ghidra)'}")
    print(f"Metadata        : ObjC={exe.get('has_objc_metadata')} | Swift={exe.get('has_swift_metadata')} | __RESTRICT={exe.get('has_restrict_segment')}")


if __name__ == "__main__":
    main()
