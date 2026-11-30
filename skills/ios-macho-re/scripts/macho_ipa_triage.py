#!/usr/bin/env python3
"""Cross-platform iOS IPA & Mach-O Triage Tool (FairPlay `cryptid`, Fat Universal, ObjC/Swift).

Runs on Windows, Linux, and macOS using 100% Python stdlib (no `otool` required!).
Usage:
    python macho_ipa_triage.py Target.ipa [--json]
    python macho_ipa_triage.py TargetMachO [--json]

Exit Codes:
    0 - Valid IPA or Mach-O analyzed successfully
    2 - File not found
    3 - Invalid or corrupted IPA / Mach-O binary format
"""
import argparse
import json
import os
import plistlib
import struct
import sys
import zipfile


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


MH_MAGIC_32 = 0xFEEDFACE
MH_CIGAM_32 = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

CPU_TYPES = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM32",
    0x0100000C: "ARM64",
}

LC_SEGMENT = 0x01
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


class TriageError(Exception):
    def __init__(self, code, message, exit_code=3):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def parse_macho_bytes(buf, label="binary"):
    if len(buf) < 28:
        raise TriageError("TRUNCATED_MACHO", f"Buffer too small ({len(buf)} bytes) for Mach-O: {label}", exit_code=3)

    magic_be = struct.unpack_from(">I", buf, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_CIGAM):
        endian_fat = ">" if magic_be == FAT_MAGIC else "<"
        nfat = struct.unpack_from(f"{endian_fat}I", buf, 4)[0]
        if nfat == 0 or nfat > 16 or 8 + nfat * 20 > len(buf):
            raise TriageError("INVALID_FAT_HEADER", f"Invalid Fat Mach-O slice count ({nfat}) in {label}", exit_code=3)
        slices = []
        for i in range(nfat):
            cputype, _, offset, size, _ = struct.unpack_from(f"{endian_fat}IIIII", buf, 8 + i * 20)
            if offset == 0 or size == 0 or offset + size > len(buf):
                raise TriageError("OUT_OF_BOUNDS_FAT_SLICE", f"Fat slice #{i} out of bounds in {label}", exit_code=3)
            slices.append(parse_macho_bytes(buf[offset : offset + size], f"{label}[{CPU_TYPES.get(cputype, hex(cputype))}]"))
        if len(slices) == 1:
            return slices[0]
        # Prefer ARM64 slice summary at top level while preserving all slices
        primary = next((s for s in slices if s.get("arch") == "ARM64"), slices[0])
        merged = dict(primary)
        merged["fat_universal"] = True
        merged["slices"] = slices
        return merged

    magic_le = struct.unpack_from("<I", buf, 0)[0]
    if magic_le in (MH_MAGIC_64, MH_CIGAM_64):
        is64 = True
        endian = "<" if magic_le == MH_MAGIC_64 else ">"
        if len(buf) < 32:
            raise TriageError("TRUNCATED_MACHO64", f"Truncated 64-bit Mach-O header in {label}", exit_code=3)
        _, cputype, _, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from(f"{endian}IIIIIIII", buf, 0)
        hdr_size = 32
    elif magic_le in (MH_MAGIC_32, MH_CIGAM_32):
        is64 = False
        endian = "<" if magic_le == MH_MAGIC_32 else ">"
        _, cputype, _, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(f"{endian}IIIIIII", buf, 0)
        hdr_size = 28
    else:
        raise TriageError("INVALID_MACHO_MAGIC", f"Unsupported Mach-O magic {hex(magic_le)} in {label}", exit_code=3)

    cryptid = None
    cryptsize = 0
    dylibs = []
    sections = []
    has_restrict = False

    pos = hdr_size
    end_cmds = min(len(buf), hdr_size + sizeofcmds)
    for _ in range(min(ncmds, 4096)):
        if pos + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", buf, pos)
        if cmdsize < 8 or pos + cmdsize > end_cmds:
            break

        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            _, _, cryptoff, cryptsize, cryptid = struct.unpack_from(f"{endian}IIIII", buf, pos)
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB) and cmdsize >= 12:
            str_off = struct.unpack_from(f"{endian}I", buf, pos + 8)[0]
            if str_off < cmdsize:
                raw = buf[pos + str_off : pos + cmdsize].split(b"\x00", 1)[0]
                dylibs.append(raw.decode("utf-8", errors="replace"))
        elif cmd == LC_SEGMENT_64 and is64 and cmdsize >= 72:
            segname = buf[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if segname.upper() == "__RESTRICT":
                has_restrict = True
            nsects = struct.unpack_from(f"{endian}I", buf, pos + 64)[0]
            sect_pos = pos + 72
            for _s in range(min(nsects, 256)):
                if sect_pos + 80 > pos + cmdsize:
                    break
                sectname = buf[sect_pos : sect_pos + 16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sections.append(f"{segname},{sectname}")
                sect_pos += 80
        elif cmd == LC_SEGMENT and not is64 and cmdsize >= 56:
            segname = buf[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if segname.upper() == "__RESTRICT":
                has_restrict = True
            nsects = struct.unpack_from(f"{endian}I", buf, pos + 48)[0]
            sect_pos = pos + 56
            for _s in range(min(nsects, 256)):
                if sect_pos + 68 > pos + cmdsize:
                    break
                sectname = buf[sect_pos : sect_pos + 16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sections.append(f"{segname},{sectname}")
                sect_pos += 68

        pos += cmdsize

    has_objc = any("__objc_" in s for s in sections)
    has_swift = any("__swift5_" in s for s in sections)

    return {
        "binary": label,
        "arch": CPU_TYPES.get(cputype, hex(cputype)),
        "bits": 64 if is64 else 32,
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
    if not os.path.isfile(path):
        raise TriageError("FILE_NOT_FOUND", f"Target file not found: {path}", exit_code=2)

    if path.lower().endswith(".ipa") or zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
                plist_candidates = [
                    n for n in names if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
                ]
                if not plist_candidates:
                    raise TriageError("INVALID_IPA_LAYOUT", f"No Payload/*.app/Info.plist found in archive: {path}", exit_code=3)

                plist_path = plist_candidates[0]
                app_dir = os.path.dirname(plist_path)
                info = plistlib.loads(zf.read(plist_path))
                exec_name = info.get("CFBundleExecutable", "")
                exec_entry = f"{app_dir}/{exec_name}"
                if exec_entry not in names:
                    raise TriageError("MISSING_IPA_EXECUTABLE", f"Executable {exec_entry} missing from IPA", exit_code=3)
                main_macho = parse_macho_bytes(zf.read(exec_entry), exec_entry)

                frameworks = [
                    n.split("/Frameworks/")[1].split("/")[0]
                    for n in names
                    if f"{app_dir}/Frameworks/" in n and ".framework/" in n
                ]
                return {
                    "ok": True,
                    "type": "IPA Archive",
                    "file": os.path.abspath(path),
                    "bundle_id": info.get("CFBundleIdentifier"),
                    "version": info.get("CFBundleShortVersionString"),
                    "min_ios": info.get("MinimumOSVersion"),
                    "executable": main_macho,
                    "embedded_frameworks": sorted(set(frameworks)),
                }
        except zipfile.BadZipFile as exc:
            raise TriageError("CORRUPTED_IPA_ZIP", f"Invalid IPA ZIP archive ({exc}): {path}", exit_code=3)
        except plistlib.InvalidFileException as exc:
            raise TriageError("INVALID_INFO_PLIST", f"Corrupted Info.plist ({exc}): {path}", exit_code=3)

    try:
        with open(path, "rb") as f:
            buf = f.read()
    except OSError as exc:
        raise TriageError("IO_ERROR", f"Cannot read file ({exc}): {path}", exit_code=2)

    return {
        "ok": True,
        "type": "Mach-O Binary",
        "file": os.path.abspath(path),
        "executable": parse_macho_bytes(buf, os.path.basename(path)),
    }


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Inspect iOS IPA / Mach-O FairPlay cryptid and runtime metadata.")
    parser.add_argument("target", help="Path to .ipa or Mach-O binary")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    try:
        rep = inspect_target(args.target)
    except TriageError as err:
        if args.json:
            print(json.dumps({"ok": False, "error_code": err.code, "error": err.message}, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] ({err.code}) {err.message}", file=sys.stderr)
        raise SystemExit(err.exit_code)

    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return

    exe = rep["executable"]
    print(f"=== iOS Triage Report ({rep['type']}): {os.path.basename(rep['file'])} ===")
    if rep["type"] == "IPA Archive":
        print(f"Bundle ID       : {rep['bundle_id']} (v{rep['version']}, min iOS {rep['min_ios']})")
        print(f"Frameworks      : {', '.join(rep['embedded_frameworks']) or 'None'}")
    print(f"Architecture    : {exe.get('arch')} (Universal Fat: {bool(exe.get('fat_universal'))})")
    print(
        f"FairPlay cryptid: {exe.get('fairplay_cryptid')} -> "
        f"{'ENCRYPTED (STOP STATIC DECOMPILATION!)' if exe.get('fairplay_encrypted') else 'Decrypted (Ready for IDA/Ghidra)'}"
    )
    print(f"Metadata        : ObjC={exe.get('has_objc_metadata')} | Swift={exe.get('has_swift_metadata')} | __RESTRICT={exe.get('has_restrict_segment')}")


if __name__ == "__main__":
    main()
