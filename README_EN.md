# Awesome Mobile Reverse Engineering MCP & Agent Skills

<p align="center">
  <strong>Battle-Tested MCP Servers, Pitfall Matrix, Ready-to-Use Config Profiles & Original Agent Skills for Commercial Android & iOS Reverse Engineering</strong>
</p>

<p align="center">
  <a href="./README_EN.md">English</a> ·
  <a href="./README.md">简体中文</a> ·
  <a href="./skills/">Original Mobile RE Skills (5)</a> ·
  <a href="./configs/">MCP Config Profiles</a> ·
  <a href="./CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <a href="https://github.com/muyang520/awesome-mobile-re-mcp-skills/actions/workflows/validate.yml"><img src="https://github.com/muyang520/awesome-mobile-re-mcp-skills/actions/workflows/validate.yml/badge.svg" alt="Validate Skills & Configs" /></a>
  <img src="https://img.shields.io/badge/Awesome-Mobile%20RE%20%C3%97%20AI-2563EB?style=flat-square" alt="Awesome Mobile RE x AI" />
  <img src="https://img.shields.io/badge/Agent%20Skills-Claude%20Code%20%7C%20Cursor%20%7C%20Antigravity-10B981?style=flat-square" alt="Agent Skills" />
  <a href="https://github.com/muyang520/awesome-mobile-re-mcp-skills/stargazers"><img src="https://img.shields.io/github/stars/muyang520/awesome-mobile-re-mcp-skills?style=flat-square&color=F59E0B" alt="GitHub Stars" /></a>
  <a href="./CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-Welcome-brightgreen?style=flat-square" alt="PRs Welcome" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <img src="./assets/architecture.jpg" width="860" alt="Awesome Mobile RE & AI Skills Architecture" />
</p>

---

## Why This Repository Exists

Most "Awesome Reverse Engineering MCP" lists on GitHub focus on desktop ELF/PE crackmes or CTF binaries without testing real-world **commercial Android and iOS applications** (APK/IPA packers, Flutter BoringSSL, JNI dynamic registration, OLLVM control-flow flattening, Frida 17 breaking changes, and API signature reconstruction). Connecting raw LLMs to reverse engineering tools without domain guardrails causes four recurring failures:

1. **Frida 17 API Hallucinations**: Models output deprecated Frida 15/16 calls (`Memory.readUtf8String(p)`) that crash immediately on Frida 17 (`p.readUtf8String()`);
2. **Context Window Blowups on OLLVM**: Agents repeatedly decompile 3,000-line flattened `switch-case` state machines, burning 50k+ tokens while hallucinating algorithm logic;
3. **Blind Static Analysis on Encrypted Targets**: Decompiling App Store Mach-O binaries with FairPlay `cryptid=1` or Android `.so` files before `.init_array` string decryption runs;
4. **Unverified Signature Guessing**: Writing Python AES/HMAC scripts without verifying against a live Frida ground-truth test vector, resulting in mismatched hashes due to subtle hex-case, JSON spacing, or byte-signing bugs.

This repository combines **5 original production-grade Mobile RE `SKILL.md` runbooks**, **30+ live-verified Reverse Engineering MCP servers with field-tested pitfall notes**, and **scenario-split `mcp_config` templates**.

---

## 1. Included Original Mobile RE Agent Skills (`./skills/`)

All five skills inside [`./skills/`](./skills/) follow the standard progressive-disclosure `SKILL.md` format (zero token overhead until triggered):

| Skill | Path | Core Engineering Capability |
| :--- | :--- | :--- |
| **`flutter-https-capture`** | [`skills/flutter-https-capture/SKILL.md`](./skills/flutter-https-capture/SKILL.md) | **3-Tier Flutter HTTPS Interception SOP**: Enforces Layer-3 VPN/TUN routing + QUIC blocking first, checks all 4 hard boundaries of `mitmproxy --emudhra` (including Oct 2026 CA blocklists), guides `reFlutter` V2/V3 signature checks, and provides Frida 17 BoringSSL XREF-based hooking. |
| **`android-frida-hook`** | [`skills/android-frida-hook/SKILL.md`](./skills/android-frida-hook/SKILL.md) | **Frida 16/17 Safe Android Hooking**: Eliminates `Memory.*` removal crashes, auto-iterates obfuscated Java `.overloads`, safely serializes `byte[]` ciphertext as Hex, switches secondary `DexClassLoader`s, and triages VPN/Proxy & SSL Pinning checks. |
| **`so-jni-triage`** | [`skills/so-jni-triage/SKILL.md`](./skills/so-jni-triage/SKILL.md) | **Android Native `.so` & JNI Triage**: Checks `.init_array` string encryption and SO packers first, includes a 2-second `libart.so!RegisterNatives` `module + offset` resolver, and pivots away from OLLVM token traps to Unidbg + `trace-ui` backward taint analysis. |
| **`ios-macho-re`** | [`skills/ios-macho-re/SKILL.md`](./skills/ios-macho-re/SKILL.md) | **iOS IPA & Mach-O Triage**: Enforces `LC_ENCRYPTION_INFO` (`cryptid == 0`) verification before static analysis, separates ObjC `objc_msgSend` (`x0/x1` ARM64 ABI) from Swift static dispatch, and provides Frida 17 ObjC hooks + LLDB ASLR slide formulas. |
| **`protocol-sign-reconstruct`** | [`skills/protocol-sign-reconstruct/SKILL.md`](./skills/protocol-sign-reconstruct/SKILL.md) | **API Signature & Protocol Reconstruction SOP**: Uses 3-packet differential capture + top-down interceptor tracing + mandatory Frida ground-truth test vectors (`assert actual == expected`) to guarantee 1:1 byte-accurate Python reproductions. |

---

## 2. Quick Installation (Windows / macOS / Linux)

### Windows PowerShell
```powershell
git clone https://github.com/muyang520/awesome-mobile-re-mcp-skills.git

# Google Antigravity (global plugin)
Copy-Item -Recurse -Force .\awesome-mobile-re-mcp-skills "$HOME\.gemini\config\plugins\awesome-mobile-re-mcp-skills"

# Claude Code
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse -Force .\awesome-mobile-re-mcp-skills\skills\* "$HOME\.claude\skills\"

# Workspace-scoped (Cursor / Windsurf / Codex / Antigravity)
New-Item -ItemType Directory -Force .\.agents\skills | Out-Null
Copy-Item -Recurse -Force .\awesome-mobile-re-mcp-skills\skills\* .\.agents\skills\
```

### macOS / Linux
```bash
git clone https://github.com/muyang520/awesome-mobile-re-mcp-skills.git

# Google Antigravity (global plugin)
cp -r awesome-mobile-re-mcp-skills ~/.gemini/config/plugins/awesome-mobile-re-mcp-skills

# Claude Code
mkdir -p ~/.claude/skills && cp -r awesome-mobile-re-mcp-skills/skills/* ~/.claude/skills/

# Workspace-scoped (Cursor / Windsurf / Codex / Gemini CLI)
mkdir -p .agents/skills && cp -r awesome-mobile-re-mcp-skills/skills/* .agents/skills/
```

---

## 3. Ready-to-Use Workflow Prompts

- **1:1 API Signature Reconstruction (`mitmproxy-mcp` + `jadx-ai-mcp` + `frida`)**:
  > `Using protocol-sign-reconstruct and android-frida-hook: diff the latest 3 /api/v1/feed requests in mitmproxy to isolate dynamic signature headers, trace the OkHttp Interceptor in JADX, capture one live Frida 17 ground-truth vector (plaintext hex, key/IV, output), and write a standalone Python script verified via assert against the captured packet.`

- **Native `.so` JNI Resolution & OLLVM Taint Analysis (`ida-pro-mcp` + `frida` + `trace-ui`)**:
  > `Follow so-jni-triage on libencrypt.so: check .init_array for string decryption constructors, generate a Frida 17 libart.so RegisterNatives resolver to get nativeSign's static offset, and if IDA shows an OLLVM flattened state machine, stop decompiling and trace backward from the output buffer using trace-ui.`

- **Flutter HTTPS Traffic Triage**:
  > `Target is an Android 14 Flutter app showing zero traffic under system Wi-Fi proxy + user CA cert. Run the flutter-https-capture triage tree and give me the lowest-cost capture setup.`

---

## 4. Curated Reverse Engineering MCP Servers & Pitfall Matrix

### 4.1 Static Decompilers & Disassemblers

| Repository | Engine | Best For | Field Pitfalls & Practical Notes | Rating |
| :--- | :--- | :--- | :--- | :---: |
| **[mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)** | IDA Pro (8.3 / 9.x) | Primary static MCP for Android `.so` & iOS `Mach-O` pseudocode, renaming, XREFs, and IDAPython | Match IDA's active Python interpreter with `ida-pro-mcp --install`; avoid calling decompile repeatedly on giant OLLVM flattened functions. | ⭐⭐⭐⭐⭐ |
| **[zinja-coder/jadx-ai-mcp](https://github.com/zinja-coder/jadx-ai-mcp)** | JADX-GUI | Live Android APK Java/Smali search, cross-references, and `AndroidManifest.xml` inspection | Requires both the JADX-GUI `.jar` plugin and `uv run jadx_mcp.py`; narrow down target classes via string constants first on multi-DEX apps. | ⭐⭐⭐⭐⭐ |
| **[LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)** | Ghidra | Free cross-platform decompilation (`uvx` ready) for ARM64 ELF, Mach-O, and PE | Wait for Ghidra's background Auto-Analysis to finish on large binaries (`libflutter.so` / `libil2cpp.so`) before querying XREFs. See also **[bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp)**. | ⭐⭐⭐⭐⭐ |
| **[radareorg/radare2-mcp](https://github.com/radareorg/radare2-mcp)** | radare2 (`r2mcp`) | Official lightweight C server (`r2pm -Uci r2mcp`) for instant header, section, import/export, and `cryptid` checks | Ideal fast triage tool without spinning up a heavy GUI decompiler. | ⭐⭐⭐⭐⭐ |
| **[fosdickio/binary_ninja_mcp](https://github.com/fosdickio/binary_ninja_mcp)** | Binary Ninja | MLIL/HLIL intermediate-language analysis and deobfuscation | Alternatives: **[MCPPhalanx/binaryninja-mcp](https://github.com/MCPPhalanx/binaryninja-mcp)** and **[symgraph/BinAssistMCP](https://github.com/symgraph/BinAssistMCP)**. | ⭐⭐⭐⭐ |
| **[sandbornm/angr_mcp](https://github.com/sandbornm/angr_mcp)** | angr | Symbolic execution, CFG recovery, and constraint solving | Scope to isolated verification routines to avoid path explosion on full SDKs. | ⭐⭐⭐⭐ |

### 4.2 Dynamic Hooking, Native Emulation & Instruction Tracing

| Repository | Engine | Best For | Field Pitfalls & Practical Notes | Rating |
| :--- | :--- | :--- | :--- | :---: |
| **[monkeywave/frida-mobile-mcp](https://github.com/monkeywave/frida-mobile-mcp)** | Frida 17.x (`npx`) | Mobile-first Frida MCP for Android & iOS with `doctor` checks, Java/ObjC/Native hooks, and Gadget helpers | Align `frida-server` and host `frida` major versions (`17.x`); use custom port & patched server builds on anti-Frida targets. | ⭐⭐⭐⭐⭐ |
| **[dnakov/frida-mcp](https://github.com/dnakov/frida-mcp)** | Frida (`stdio`) | Compact, low-token Frida MCP server | Alternatives: **[majimboo/rexd-frida-mcp](https://github.com/majimboo/rexd-frida-mcp)** and Go binary **[crissyfield/super-trouper](https://github.com/crissyfield/super-trouper)**. | ⭐⭐⭐⭐ |
| **[zhkl0228/unidbg](https://github.com/zhkl0228/unidbg)** | Unidbg (ARM32/64) | Emulate Android `.so` and iOS Mach-O cryptography on desktop without device anti-debugging | Capture real runtime JNI inputs via Frida first so the LLM can stub `AbstractJni` accurately without guessing. | ⭐⭐⭐⭐⭐ |
| **[imj01y/trace-ui](https://github.com/imj01y/trace-ui)** | Unidbg / GumTrace MCP | High-performance ARM64 execution trace viewer with built-in MCP for **backward taint tracking** & crypto detection | Best workflow against OLLVM: generate trace in Unidbg -> query `trace-ui` MCP backward from final signature buffer to key schedule. | ⭐⭐⭐⭐⭐ |
| **[misslng/WebTraceView](https://github.com/misslng/WebTraceView)** | Unidbg Trace MCP | Browser-based Unidbg instruction trace inspector with conversational MCP memory/watchpoint queries | Query sliced address ranges via MCP tools—never paste multi-hundred-MB raw trace files into chat. | ⭐⭐⭐⭐⭐ |

### 4.3 Debuggers & Mobile Device Bridges

| Repository | Engine | Best For | Field Pitfalls & Practical Notes | Rating |
| :--- | :--- | :--- | :--- | :---: |
| **[FlashZ/adb-mcp](https://github.com/FlashZ/adb-mcp)** | Android ADB | ~90 structured JSON ADB tools (APK/SO pull, logcat, port forwarding, UI screenshots) | Set `ADB_SERIAL` when multiple devices/emulators are attached. See also **[fullread/DeepADB](https://github.com/fullread/DeepADB)**. | ⭐⭐⭐⭐⭐ |
| **[stass/lldb-mcp](https://github.com/stass/lldb-mcp)** | LLDB | Remote `debugserver` / `lldb-server` breakpoints, register inspection, and backtraces on iOS & Android NDK | Always add runtime ASLR slide (`image list -o -f`) before setting static IDA addresses. See also **[FYTJ/lldb-mcp-server](https://github.com/FYTJ/lldb-mcp-server)**. | ⭐⭐⭐⭐ |
| **[joshuayoes/ios-simulator-mcp](https://github.com/joshuayoes/ios-simulator-mcp)** | `xcrun simctl` / IDB | iOS Simulator UI hierarchy inspection, tap automation, and screenshots | For unified Android + iOS real-device automation, see **[mobile-next/mobile-mcp](https://github.com/mobile-next/mobile-mcp)**. | ⭐⭐⭐⭐ |
| **[duty1g/x64dbg-mcp-server](https://github.com/duty1g/x64dbg-mcp-server)** | x64dbg (Zig) | Zero-dependency Windows PE & emulator debugging over HTTP/SSE | Alternatives: **[bromoket/x64dbg_mcp](https://github.com/bromoket/x64dbg_mcp)** and **[bivex/x64dbgMCP-Reworked](https://github.com/bivex/x64dbgMCP-Reworked)**. | ⭐⭐⭐⭐ |

### 4.4 MITM Traffic Analysis & Mobile Security Scanners

| Repository | Engine | Best For | Field Pitfalls & Practical Notes | Rating |
| :--- | :--- | :--- | :--- | :---: |
| **[snapspecter/mitmproxy-mcp](https://github.com/snapspecter/mitmproxy-mcp)** | mitmproxy | Live HTTPS packet filtering, multi-request header diffing (`sign`/`nonce`/`timestamp`), and replay | For offline `.mitm` capture files, pair with **[u33pk/mitmproxy-mcp](https://github.com/u33pk/mitmproxy-mcp)**. Always filter by target domain to save tokens. | ⭐⭐⭐⭐⭐ |
| **[PortSwigger/mcp-server](https://github.com/PortSwigger/mcp-server)** | Burp Suite Official | Official PortSwigger BApp connecting Proxy History and Repeater to MCP clients | For 60+ Burp Pro scanner/Intruder tools, see **[Den-Sec/burp-mcp](https://github.com/Den-Sec/burp-mcp)** or **[Cyreslab-AI/burpsuite-mcp-server](https://github.com/Cyreslab-AI/burpsuite-mcp-server)**. | ⭐⭐⭐⭐⭐ |
| **[SecFathy/APktool-MCP](https://github.com/SecFathy/APktool-MCP)** | Apktool | Decoding `AndroidManifest.xml`, `network_security_config.xml`, resources, and Smali | Check APK Signature Scheme V2/V3 enforcement before repackaging. | ⭐⭐⭐⭐ |
| **[plur1bu5/mobsf-mcp](https://github.com/plur1bu5/mobsf-mcp)** | MobSF | Automated APK/IPA static & dynamic security triage | Great for initial 5-minute attack-surface reconnaissance. | ⭐⭐⭐⭐ |

### 4.5 End-to-End Ecosystems & Community Lists
- **[morluto/rea](https://github.com/morluto/rea)** — Unified CLI & MCP orchestrator for multi-tool reverse engineering workflows.
- **[Masriyan/Claude-Code-CyberSecurity-Skill](https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill)** & **[wshobson/agents](https://github.com/wshobson/agents)** — General ELF/PE/Mach-O binary analysis skills.
- **[zhuyansen/awesome-ai-reverse-engineering](https://github.com/zhuyansen/awesome-ai-reverse-engineering)** & **[crowdere/Awesome-RE-MCP](https://github.com/crowdere/Awesome-RE-MCP)** — General binary reverse engineering MCP catalogs.

---

## 5. Scenario-Split MCP Configuration Profiles (`./configs/`)

Mounting 15+ MCP servers simultaneously wastes tens of thousands of tokens per turn and degrades tool-calling accuracy. Copy only the profile matching your target from [`./configs/`](./configs/):

- **Android App Reverse Engineering Stack (5 servers)** -> [`configs/mcp_config.android-re.json`](./configs/mcp_config.android-re.json)
- **iOS App Reverse Engineering Stack (6 servers)** -> [`configs/mcp_config.ios-re.json`](./configs/mcp_config.ios-re.json)
- **Full Reference Dictionary** -> [`configs/mcp_config.full.json`](./configs/mcp_config.full.json)

---

## 6. Maintainer & Community

Maintained by **Muyang ([@muyang520](https://github.com/muyang520))**:

- **YouTube**: [@muyang520](https://www.youtube.com/@muyang520)
- **Bilibili**: [space.bilibili.com/439348342](https://space.bilibili.com/439348342)
- **X (Twitter)**: [@muyang9459486](https://x.com/muyang9459486)
- **Medium / Dev.to**: [@muyang520](https://medium.com/@muyang520) · [dev.to/muyang](https://dev.to/muyang)
- **WeChat Official Account**: `沐阳逆向学习` ｜ **WeChat**: `Ays971124`

<p align="center">
  <a href="https://star-history.com/#muyang520/awesome-mobile-re-mcp-skills&Date">
    <img src="https://api.star-history.com/svg?repos=muyang520/awesome-mobile-re-mcp-skills&type=Date" width="680" alt="Star History Chart" />
  </a>
</p>

---

## 7. Legal & Authorized Security Research Notice

All documentation, MCP configurations, and Agent Skills in this repository are provided **strictly for authorized security auditing, defensive hardening of applications you own or have explicit written permission to test, academic research, and CTF competitions**. Users are solely responsible for complying with all applicable laws and regulations.
