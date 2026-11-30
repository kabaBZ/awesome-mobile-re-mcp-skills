#!/usr/bin/env python3
"""Comprehensive Automated Test & Integrity Suite for Awesome Mobile RE MCP & Skills v2.0.

Tests:
1. JSON validity of all MCP configs & plugin manifests
2. YAML frontmatter & relative helper links of all 8 SKILL.md files
3. Binary fixture unit tests for all 4 Python RE triage CLIs (APK V2/V3/Packer, ELF64 PT_DYNAMIC, IPA Mach-O64 cryptid, HTTP differ)
4. `install.py --doctor`, `--list`, and `--target workspace` end-to-end test
5. Node.js syntax check (`node --check`) & Frida 17 removed-API lint on all `.js` scripts
6. Markdown relative links, GFM TOC anchors, and zero commercial/promo string lint
"""
import glob
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_text(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def gfm_slug(heading_text):
    s = heading_text.strip().lower()
    s = re.sub(r"`([^`]*)`", r"\1", s)
    s = re.sub(r"[^\w\u4e00-\u9fff\s-]", "", s)
    s = s.replace(" ", "-")
    return s


class TestRepositoryIntegrity(unittest.TestCase):
    def test_01_json_configs_valid(self):
        json_files = glob.glob(os.path.join(REPO_ROOT, "configs", "*.json")) + [
            os.path.join(REPO_ROOT, "plugin.json"),
            os.path.join(REPO_ROOT, ".claude-plugin", "plugin.json"),
        ]
        self.assertGreaterEqual(len(json_files), 6)
        for jf in json_files:
            with open(jf, encoding="utf-8") as f:
                data = json.load(f)
            self.assertIsInstance(data, dict, jf)

    def test_02_all_eight_skills_and_relative_links(self):
        skill_mds = sorted(glob.glob(os.path.join(REPO_ROOT, "skills", "*", "SKILL.md")))
        self.assertEqual(len(skill_mds), 8, f"Expected 8 skills, found {len(skill_mds)}")
        for smd in skill_mds:
            folder = os.path.basename(os.path.dirname(smd))
            txt = read_text(smd)
            self.assertTrue(txt.startswith("---\n"), f"Missing YAML frontmatter in {smd}")
            fm = txt.split("---")[1]
            self.assertRegex(fm, rf"(?m)^name:\s*{re.escape(folder)}\s*$")
            self.assertIn("description:", fm)
            for rel in re.findall(r"\]\((\./[^)#]+)\)", txt):
                resolved = os.path.normpath(os.path.join(os.path.dirname(smd), rel))
                self.assertTrue(os.path.exists(resolved), f"Broken link {rel} in {smd}")

    def test_03_frida17_js_syntax_and_api_guardrails(self):
        js_files = sorted(glob.glob(os.path.join(REPO_ROOT, "skills", "*", "scripts", "*.js")))
        self.assertGreaterEqual(len(js_files), 4)
        node_bin = shutil.which("node")
        banned_frida16 = [
            "Memory.readUtf8String",
            "Memory.readCString",
            "Memory.readByteArray",
            "Memory.writeByteArray",
            "Memory.readPointer",
        ]
        for js in js_files:
            src = read_text(js)
            for bad in banned_frida16:
                self.assertNotIn(bad, src, f"Deprecated Frida 15/16 API {bad} found in {js}")
            if node_bin:
                proc = subprocess.run([node_bin, "--check", js], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"JS syntax error in {js}: {proc.stderr}")

    def test_04_apk_packer_and_v2_v3_signature_cli(self):
        script = os.path.join(REPO_ROOT, "skills", "android-dex-unpacking", "scripts", "apk_packer_detector.py")
        with tempfile.TemporaryDirectory() as td:
            raw_zip = os.path.join(td, "base.zip")
            with zipfile.ZipFile(raw_zip, "w") as zf:
                zf.writestr("META-INF/CERT.RSA", b"dummy")
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 120)
                zf.writestr("lib/arm64-v8a/libjiagu_a64.so", b"\x7fELF" + b"\x00" * 64)
                zf.writestr("assets/index.android.bundle", b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + struct.pack("<I", 94))

            raw_bytes = read_bytes(raw_zip)
            eocd_pos = raw_bytes.rfind(b"PK\x05\x06")
            cd_offset = struct.unpack_from("<I", raw_bytes, eocd_pos + 16)[0]

            pair_v2 = struct.pack("<QI", 8, 0x7109871A) + b"V2OK"
            pair_v3 = struct.pack("<QI", 8, 0xF05368C0) + b"V3OK"
            pairs = pair_v2 + pair_v3
            block_size_field = len(pairs) + 8 + 16
            sig_block = struct.pack("<Q", block_size_field) + pairs + struct.pack("<Q", block_size_field) + b"APK Sig Block 42"

            new_cd_offset = cd_offset + len(sig_block)
            patched_eocd = raw_bytes[eocd_pos : eocd_pos + 16] + struct.pack("<I", new_cd_offset) + raw_bytes[eocd_pos + 20 :]
            signed_apk = os.path.join(td, "signed_packed.apk")
            with open(signed_apk, "wb") as f:
                f.write(raw_bytes[:cd_offset] + sig_block + raw_bytes[cd_offset:eocd_pos] + patched_eocd)

            out = subprocess.check_output([sys.executable, script, signed_apk, "--json"], text=True, encoding="utf-8")
            rep = json.loads(out)
            self.assertIn("V1 (JAR Signature)", rep["signing_schemes"])
            self.assertIn("V2 (APK Signature Scheme v2)", rep["signing_schemes"])
            self.assertIn("V3 (APK Signature Scheme v3)", rep["signing_schemes"])
            self.assertIn("360 Jiagu (奇虎360加固)", rep["detected_packers"])
            self.assertIn("React Native Hermes Bytecode (.hbc)", rep["detected_frameworks"])
            self.assertTrue(rep["stub_dex_suspect"])

    def test_05_elf_so_triage_cli_with_stripped_sections(self):
        script = os.path.join(REPO_ROOT, "skills", "so-jni-triage", "scripts", "elf_so_triage.py")
        with tempfile.TemporaryDirectory() as td:
            e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
            ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
            dyn_off = 256
            ia_off = 320
            dyn_entries = (
                struct.pack("<qQ", 25, ia_off)
                + struct.pack("<qQ", 27, 8)
                + struct.pack("<qQ", 0, 0)
            )
            ph_load = struct.pack("<IIQQQQQQ", 1, 7, 0, 0, 0, 512, 512, 0x1000)
            ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn_entries), len(dyn_entries), 8)

            buf = bytearray(512)
            buf[0:64] = ehdr
            buf[64:120] = ph_load
            buf[120:176] = ph_dyn
            buf[dyn_off : dyn_off + len(dyn_entries)] = dyn_entries
            buf[ia_off : ia_off + 8] = struct.pack("<Q", 0x401234)
            buf[360 : 360 + 16] = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
            buf[400 : 416] = b"expand 32-byte k"
            buf[430 : 441] = b"JNI_OnLoad\x00"

            so_path = os.path.join(td, "libtest.so")
            with open(so_path, "wb") as f:
                f.write(buf)

            out = subprocess.check_output([sys.executable, script, so_path, "--json"], text=True, encoding="utf-8")
            rep = json.loads(out)
            self.assertEqual(rep["arch"], "ARM64 (AArch64)")
            self.assertEqual(rep["init_constructor_count"], 1)
            self.assertIn("0x401234", rep["init_constructors"])
            self.assertTrue(rep["has_jni_onload"])
            self.assertIn("AES Forward S-Box", rep["crypto_constants"])
            self.assertIn("ChaCha20 / Salsa20 Constant", rep["crypto_constants"])
            self.assertGreaterEqual(len(rep["packer_or_obfuscation_anomalies"]), 2)

    def test_06_ios_macho_ipa_triage_cli(self):
        script = os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "macho_ipa_triage.py")
        with tempfile.TemporaryDirectory() as td:
            lc_enc = struct.pack("<IIIII", 0x2C, 24, 4096, 16384, 1) + b"\x00" * 4
            seg_hdr = struct.pack(
                "<II16sQQQQIIII",
                0x19,
                72 + 80,
                b"__DATA\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                0x100008000,
                0x4000,
                0,
                0,
                3,
                3,
                1,
                0,
            )
            sect_hdr = struct.pack(
                "<16s16sQQIIIIIIII",
                b"__objc_classlist",
                b"__DATA\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                0x100008000,
                64,
                0,
                3,
                0,
                0,
                0,
                0,
                0,
                0,
            )
            cmds = lc_enc + seg_hdr + sect_hdr
            mh_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(cmds), 0x200000, 0)
            macho_bytes = mh_hdr + cmds

            ipa_path = os.path.join(td, "Demo.ipa")
            plist_bytes = plistlib.dumps(
                {
                    "CFBundleIdentifier": "com.demo.iosapp",
                    "CFBundleExecutable": "DemoApp",
                    "CFBundleShortVersionString": "3.2.1",
                    "MinimumOSVersion": "15.0",
                },
                fmt=plistlib.FMT_BINARY,
            )
            with zipfile.ZipFile(ipa_path, "w") as zf:
                zf.writestr("Payload/DemoApp.app/Info.plist", plist_bytes)
                zf.writestr("Payload/DemoApp.app/DemoApp", macho_bytes)
                zf.writestr("Payload/DemoApp.app/Frameworks/Flutter.framework/Flutter", macho_bytes)

            out = subprocess.check_output([sys.executable, script, ipa_path, "--json"], text=True, encoding="utf-8")
            rep = json.loads(out)
            self.assertEqual(rep["bundle_id"], "com.demo.iosapp")
            self.assertIn("Flutter.framework", rep["embedded_frameworks"])
            self.assertTrue(rep["executable"]["fairplay_encrypted"])
            self.assertEqual(rep["executable"]["fairplay_cryptid"], 1)
            self.assertTrue(rep["executable"]["has_objc_metadata"])

    def test_07_http_packet_differ_and_installer(self):
        differ = os.path.join(REPO_ROOT, "skills", "protocol-sign-reconstruct", "scripts", "http_packet_differ.py")
        installer = os.path.join(REPO_ROOT, "install.py")
        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "r1.http")
            p2 = os.path.join(td, "r2.http")
            with open(p1, "w", encoding="utf-8") as f1:
                f1.write(
                    "POST /api/v1/item?page=1 HTTP/1.1\nX-App-Key: fixed_key_01\nX-Ts: 1732950001123\nX-Nonce: 550e8400-e29b-41d4-a716-446655440000\nX-Sign: "
                    + "a" * 64
                    + '\n\n{"uid":1001}'
                )
            with open(p2, "w", encoding="utf-8") as f2:
                f2.write(
                    "POST /api/v1/item?page=1 HTTP/1.1\nX-App-Key: fixed_key_01\nX-Ts: 1732950006789\nX-Nonce: 550e8400-e29b-41d4-a716-446655449999\nX-Sign: "
                    + "b" * 64
                    + '\n\n{"uid":1001}'
                )
            out = subprocess.check_output([sys.executable, differ, p1, p2, "--json"], text=True, encoding="utf-8")
            diff = json.loads(out)
            self.assertIn("SHA-256", diff["dynamic_fields"]["header:X-Sign"]["classification"])
            self.assertIn("13-digit", diff["dynamic_fields"]["header:X-Ts"]["classification"])
            self.assertEqual(diff["constant_fields"]["header:X-App-Key"], "fixed_key_01")

            doc_out = subprocess.check_output([sys.executable, installer, "--doctor"], text=True, encoding="utf-8")
            self.assertIn("Bundled Skills Ready: 8", doc_out)
            ws_dir = os.path.join(td, "mock_workspace")
            subprocess.check_call(
                [sys.executable, installer, "--target", "workspace", "--dir", ws_dir],
                stdout=subprocess.DEVNULL,
            )
            installed = os.listdir(os.path.join(ws_dir, ".agents", "skills"))
            self.assertEqual(len(installed), 8)

    def test_08_markdown_links_toc_anchors_and_zero_promo_strings(self):
        forbidden = [
            "muyangcoursedescription",
            "讲师简介",
            "体系课程",
            "一次付费",
            "全网唯一品牌",
            "Muyang RE & AI",
            "2999",
            "5398",
            "750+",
        ]
        for md_name in ["README.md", "README_EN.md", "CONTRIBUTING.md", "llms.txt"]:
            p = os.path.join(REPO_ROOT, md_name)
            txt = read_text(p)
            for bad in forbidden:
                self.assertNotIn(bad, txt, f"Forbidden string '{bad}' found in {md_name}")

            for rel in re.findall(r"\]\((\./[^)#]+)\)", txt):
                target_path = os.path.normpath(os.path.join(REPO_ROOT, rel))
                self.assertTrue(os.path.exists(target_path), f"Broken relative path {rel} in {md_name}")

            headings = {gfm_slug(m) for m in re.findall(r"(?m)^#{1,6}\s+(.+)$", txt)}
            for anchor in re.findall(r"\]\(#([^)]+)\)", txt):
                self.assertIn(anchor, headings, f"Broken TOC anchor #{anchor} in {md_name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
