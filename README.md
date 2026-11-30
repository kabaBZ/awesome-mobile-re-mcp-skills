# Awesome Mobile Reverse Engineering MCP & Agent Skills

<p align="center">
  <strong>面向 Android / iOS 商业级应用逆向的精选 MCP 服务避坑榜、一键配置模板与原创实战 Agent Skills</strong>
</p>

<p align="center">
  <a href="./README.md">简体中文</a> ·
  <a href="./README_EN.md">English</a> ·
  <a href="./skills/">原创移动逆向 Skills (5)</a> ·
  <a href="./configs/">一键 MCP 配置模板</a> ·
  <a href="./CONTRIBUTING.md">贡献指南</a>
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

## 为什么做这个仓库？

目前 GitHub 上的逆向 MCP 汇总大多偏向桌面端 ELF/PE 或 CTF 题目，且只罗列链接、不讲实战兼容坑。而在真实的 **Android / iOS 应用安全审计与逆向分析**（抓包对抗、DEX/IPA 脱壳、JNI 动态注册、OLLVM 混淆、Frida 17 断代升级、接口签名还原）中，直接裸连大模型极易遇到**四大痛点**：

1. **Frida 17 API 幻觉严重**：大模型默认输出已废弃的 Frida 15/16 `Memory.readUtf8String()`，在 Frida 17 下直接崩溃；
2. **OLLVM 瞬间烧穿 Token**：遇到控制流平坦化或大体积 APK，Agent 反复反编译几千行 `switch-case` 状态机，耗尽上下文依然还原不出算法；
3. **缺乏前置判壳意识**：iOS 没检查 FairPlay `cryptid`、安卓没看 `.init_array` 字符串加密就直接静态分析，输出全无效结论；
4. **协议还原缺乏真值对账**：AI 凭猜想写出看似合理的 AES/HMAC Python 脚本，但因字节序、大小写或 Padding 细节差异，算出的 `sign` 与真实抓包完全对不上。

本仓库结合一线移动端逆向实战持续维护，提供**「5 个开箱即用的原创移动逆向 `SKILL.md` + 30+ 经存活校验的逆向 MCP 避坑清单 + 按场景拆分的一键 `mcp_config` 模板」**。

---

## 目录

- [一、内置原创移动逆向 Agent Skills（5 大实战闭环）](#一内置原创移动逆向-agent-skills5-大实战闭环)
- [二、一键安装指南（Windows / macOS / Linux 全平台）](#二一键安装指南windows--macos--linux-全平台)
- [三、开箱即用实战 Prompt 模板（MCP + Skill 联动示例）](#三开箱即用实战-prompt-模板mcp--skill-联动示例)
- [四、逆向工程 MCP Server 精选与实测避坑榜](#四逆向工程-mcp-server-精选与实测避坑榜)
  - [4.1 静态反编译与二进制分析（IDA / Ghidra / JADX / radare2 / Binja / angr）](#41-静态反编译与二进制分析)
  - [4.2 动态 Hook、模拟执行与指令 Trace（Frida / Unidbg / 逆向污点追踪）](#42-动态-hook模拟执行与指令-trace)
  - [4.3 原生调试器与真机/模拟器桥接（LLDB / x64dbg / ADB / iOS）](#43-原生调试器与真机模拟器桥接)
  - [4.4 抓包拦截与移动安全扫描（mitmproxy / Burp Suite / MobSF / Apktool）](#44-抓包拦截与移动安全扫描)
  - [4.5 综合 AI 逆向工作流与社区索引](#45-综合-ai-逆向工作流与社区索引)
- [五、按场景拆分的一键 MCP 配置模板（`configs/`）](#五按场景拆分的一键-mcp-配置模板configs)
- [六、实战总结：AI + MCP 辅助逆向的 5 大铁律](#六实战总结ai--mcp-辅助逆向的-5-大铁律)
- [七、维护者与交流渠道](#七维护者与交流渠道)
- [八、合规与免责声明](#八合规与免责声明)

---

## 一、内置原创移动逆向 Agent Skills（5 大实战闭环）

本仓库 [`./skills/`](./skills/) 目录内置了 **5 个覆盖「抓包 → 动态 Hook → Native SO 破混淆 → iOS 脱壳分析 → 签名算法 1:1 复现」全链路的实战 SOP Skill**（零外部依赖，按需加载平时不占上下文 Token）：

| Skill 名称 | 路径 | 解决的核心痛点与实战能力 |
| :--- | :--- | :--- |
| **`flutter-https-capture`** | [`skills/flutter-https-capture/SKILL.md`](./skills/flutter-https-capture/SKILL.md) | **Flutter 抓包分层诊断流**：强制先排查三层 VPN/TUN 透明路由与 QUIC 阻断，完整内置 `mitmproxy --emudhra` 四大失效边界（含 2026.10 Google CA 吊销检查点）、`reFlutter` 重打包签名校验排错，以及 `libflutter.so` BoringSSL 字符串交叉引用动态定位脚本。 |
| **`android-frida-hook`** | [`skills/android-frida-hook/SKILL.md`](./skills/android-frida-hook/SKILL.md) | **Frida 16/17 兼容安卓 Hook 规范**：彻底根治 AI 乱写已移除的 `Memory.*` API；内置混淆重载（`.overloads`）自动遍历、`byte[]` 安全 Hex 序列化、动态 `DexClassLoader` 切换，以及 VPN/代理检测与 SSL Pinning 三层排查流。 |
| **`so-jni-triage`** | [`skills/so-jni-triage/SKILL.md`](./skills/so-jni-triage/SKILL.md) | **安卓 Native SO 与 JNI 逆向 SOP**：先查 `.init_array` 字符串解密与 SO 壳特征；提供免扣代码的 `libart.so!RegisterNatives` 动态偏移计算脚本（秒出 `module + offset`）；定死 **OLLVM 防爆 Token 规则**，引导切换 Unidbg + `trace-ui` 逆向污点追踪。 |
| **`ios-macho-re`** | [`skills/ios-macho-re/SKILL.md`](./skills/ios-macho-re/SKILL.md) | **iOS IPA 与 Mach-O 逆向工作流**：强制前置校验 FairPlay `cryptid` 脱壳状态；区分 ObjC `objc_msgSend`（ARM64 `x0/x1` 寄存器约定）与 Swift 静态派发；提供 Frida 17 安全 ObjC 追踪器、`NSURLSession` 证书绑定定位与 LLDB ASLR Slide 断点换算公式。 |
| **`protocol-sign-reconstruct`** | [`skills/protocol-sign-reconstruct/SKILL.md`](./skills/protocol-sign-reconstruct/SKILL.md) | **移动端接口签名还原与真值对账 SOP**：通过三次差分抓包锁定动态字段，自顶向下从拦截器定位加密入口；强制要求先抓取一组 Frida 实测输入输出向量（Test Vector），通过 Python `assert actual == expected` 完成字节级 1:1 对账（内置 Hex 大小写、JSON 紧凑序列化、有符号 `byte` 等 6 大排错点）。 |

---

## 二、一键安装指南（Windows / macOS / Linux 全平台）

### 1. Windows PowerShell（国内逆向主力环境）
```powershell
git clone https://github.com/muyang520/awesome-mobile-re-mcp-skills.git

# 安装到 Google Antigravity（全局插件模式，支持面板一键启停）
Copy-Item -Recurse -Force .\awesome-mobile-re-mcp-skills "$HOME\.gemini\config\plugins\awesome-mobile-re-mcp-skills"

# 安装到 Claude Code
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse -Force .\awesome-mobile-re-mcp-skills\skills\* "$HOME\.claude\skills\"

# 安装到当前逆向项目工作区（适配 Cursor / Windsurf / Codex / Antigravity）
New-Item -ItemType Directory -Force .\.agents\skills | Out-Null
Copy-Item -Recurse -Force .\awesome-mobile-re-mcp-skills\skills\* .\.agents\skills\
```

### 2. macOS / Linux（iOS 逆向与类 Unix 环境）
```bash
git clone https://github.com/muyang520/awesome-mobile-re-mcp-skills.git

# Google Antigravity 全局插件安装
cp -r awesome-mobile-re-mcp-skills ~/.gemini/config/plugins/awesome-mobile-re-mcp-skills

# Claude Code 全局 Skills 安装
mkdir -p ~/.claude/skills && cp -r awesome-mobile-re-mcp-skills/skills/* ~/.claude/skills/

# 当前项目工作区安装（Cursor / Windsurf / Codex / Gemini CLI）
mkdir -p .agents/skills && cp -r awesome-mobile-re-mcp-skills/skills/* .agents/skills/
```

---

## 三、开箱即用实战 Prompt 模板（MCP + Skill 联动示例）

装好 Skills 并按需启用 `configs/` 下的 MCP 后，可以直接复制以下指令开启高效人机协作：

- **场景 1：定位并 1:1 还原安卓混淆签名参数（联动 `mitmproxy-mcp` + `jadx-ai-mcp` + `frida`）**
  > `请结合 protocol-sign-reconstruct 与 android-frida-hook 规范：先对比 mitmproxy 最近 3 条 /api/v1/feed 请求的 Header 差异定位签名字段，在 JADX 中反查该 Header 的拦截器生成位置，生成兼容 Frida 17 的重载 Hook 脚本抓取一组真实明文与密钥向量，最后编写独立 Python 脚本并通过实测真值 assert 校验。`

- **场景 2：秒破 SO 动态注册与重度 OLLVM 混淆（联动 `ida-pro-mcp` + `frida` + `trace-ui`）**
  > `请按 so-jni-triage 流程分析 libencrypt.so：先检查 .init_array 是否存在字符串解密构造函数，生成 libart.so RegisterNatives Hook 脚本定位 nativeSign 对应的静态偏移；若 IDA 反编译发现 OLLVM 平坦化状态机，请停止拉取长伪代码，直接基于 trace-ui 的执行流从返回密文做逆向污点分析。`

- **场景 3：排查 Flutter 应用挂代理抓不到包**
  > `目标是一款 Android 14 上的商业 Flutter 应用，配好系统 Wi-Fi 代理且安装了用户证书后抓包工具完全无流量。请按 flutter-https-capture 分层诊断流给出最快抓包方案与对应脚本。`

---

## 四、逆向工程 MCP Server 精选与实测避坑榜

> 以下所有仓库均已核验 GitHub 在线状态与启动方式。标注 **★ 移动端主力** 的项目非常适合日常 Android / iOS 逆向搭配使用。

### 4.1 静态反编译与二进制分析

| 项目仓库 | 对接引擎 | 适用场景 | 实战避坑提醒（必看） | 推荐度 |
| :--- | :--- | :--- | :--- | :---: |
| **[mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)** | IDA Pro (8.3 / 9.x) | ★ 移动端主力：安卓 `.so` / iOS `Mach-O` 伪代码读取、重命名变量、交叉引用与 IDAPython 执行 | 需确保 IDA 使用的 Python 环境与运行 `ida-pro-mcp --install` 的环境一致；碰到 OLLVM 大函数切勿让 AI 无限调反编译，先用 Frida 测清入参出参。 | ⭐⭐⭐⭐⭐ |
| **[zinja-coder/jadx-ai-mcp](https://github.com/zinja-coder/jadx-ai-mcp)** | JADX-GUI | ★ 移动端主力：Android APK Java/Smali 实时搜索、类交叉引用追踪、Manifest 审计 | 需同时在 JADX-GUI 装 `.jar` 插件并用 `uv` 启动 `jadx_mcp.py`；超大型商业包（多 DEX）建议先在 JADX 里搜特征字符串缩小范围再让 AI 跟调用链。 | ⭐⭐⭐⭐⭐ |
| **[LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)** | Ghidra | 免费开源跨平台反编译（支持 ARM64 ELF / Mach-O / PE），带 HTTP 桥接与 `uvx` 免克隆启动 | 大体积 `libflutter.so` 或 Unity `libil2cpp.so` 首次 Auto-Analysis 极慢，务必等 Ghidra 右下角分析进度走完再让 MCP 查询，否则交叉引用全是空的。 | ⭐⭐⭐⭐⭐ |
| **[bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp)** | Ghidra | 社区活跃增强分支，提供更细粒度的结构体、数据类型与符号修改工具 | 注意默认端口（如 `8080`）容易与本地 Web 服务或 Burp 冲突，启动前检查端口占用。 | ⭐⭐⭐⭐ |
| **[radareorg/radare2-mcp](https://github.com/radareorg/radare2-mcp)** | radare2 (`r2mcp`) | 官方原生 C 实现，通过 `r2pm -Uci r2mcp` 一键装，极速查看 ELF/Mach-O 节表、导入导出与轻量反汇编 | 无需开厚重 GUI，极适合做**静态初筛**（查 `cryptid`、查 `.init_array`、搜十六进制常量）。 | ⭐⭐⭐⭐⭐ |
| **[fosdickio/binary_ninja_mcp](https://github.com/fosdickio/binary_ninja_mcp)** | Binary Ninja | 利用 Binja 强大的中级中间语言（MLIL/HLIL）辅助去除混淆与分析控制流 | 另有社区增强实现 **[MCPPhalanx/binaryninja-mcp](https://github.com/MCPPhalanx/binaryninja-mcp)** 与 **[symgraph/BinAssistMCP](https://github.com/symgraph/BinAssistMCP)** 可按需对比。 | ⭐⭐⭐⭐ |
| **[sandbornm/angr_mcp](https://github.com/sandbornm/angr_mcp)** | angr | 符号执行、CFG 控制流图还原与分支约束求解 | 适合独立校验函数、CTF 或小型白盒逻辑；直接对整个商业安全 SDK 跑符号执行会导致路径爆炸（State Explosion）。 | ⭐⭐⭐⭐ |

---

### 4.2 动态 Hook、模拟执行与指令 Trace

| 项目仓库 | 核心引擎 | 适用场景 | 实战避坑提醒（必看） | 推荐度 |
| :--- | :--- | :--- | :--- | :---: |
| **[monkeywave/frida-mobile-mcp](https://github.com/monkeywave/frida-mobile-mcp)** | Frida 17.x (`npx`) | ★ 移动端主力：原生面向 Android / iOS 的 Frida MCP，内置 `doctor` 环境自检、进程接管、Java/ObjC/Native Hook 与 Gadget 配置生成 | 手机端 `frida-server` 大版本必须与宿主机对齐（如 `17.x` 对 `17.x`）；强风控 App 优先用魔改 `hluda-server` 并改默认 `27042` 端口。 | ⭐⭐⭐⭐⭐ |
| **[dnakov/frida-mcp](https://github.com/dnakov/frida-mcp)** | Frida (`stdio`) | 轻量精简版 Frida MCP，工具数量克制，省上下文 Token | 另有 **[majimboo/rexd-frida-mcp](https://github.com/majimboo/rexd-frida-mcp)** 与单二进制 Go 实现 **[crissyfield/super-trouper](https://github.com/crissyfield/super-trouper)** 可选。 | ⭐⭐⭐⭐ |
| **[zhkl0228/unidbg](https://github.com/zhkl0228/unidbg)** | Unidbg (ARM32/64) | ★ 安卓/iOS 算法还原神器：脱离真机直接模拟执行 `.so` 与 Mach-O，无视大部分 `ptrace`/`/proc` 反调试 | 核心痛点在于**补环境（JNI / 系统调用 / 文件访问）**；建议先用真机 Frida 抓一组真实入参与环境变量喂给 AI 辅助补齐 `AbstractJni`。 | ⭐⭐⭐⭐⭐ |
| **[imj01y/trace-ui](https://github.com/imj01y/trace-ui)** | Unidbg / GumTrace MCP | ★ OLLVM 破局利器：高性能 ARM64 执行流可视化，**自带 MCP Server**，支持让 AI 直接对百万行指令 Trace 做**逆向污点追踪**和标准加密特征识别 | 硬刚大厂 SO 签名算法时的降维打击组合：`Unidbg 跑出 Trace -> trace-ui 挂载 MCP -> 从最终密文反向追踪寄存器写入源头`。 | ⭐⭐⭐⭐⭐ |
| **[misslng/WebTraceView](https://github.com/misslng/WebTraceView)** | Unidbg Trace MCP | 基于 Web 的 Unidbg 指令级 Trace 分析器，内置 MCP 接口支持对话式内存检索与内存读写断点排查 | Trace 日志动辄数百 MB～数 GB，务必通过内置查询工具按地址/内存区间切片检索，切勿把原始 `.trace` 文本直接读进大模型。 | ⭐⭐⭐⭐⭐ |

---

### 4.3 原生调试器与真机/模拟器桥接

| 项目仓库 | 核心引擎 | 适用场景 | 实战避坑提醒（必看） | 推荐度 |
| :--- | :--- | :--- | :--- | :---: |
| **[FlashZ/adb-mcp](https://github.com/FlashZ/adb-mcp)** | Android ADB | ★ 安卓日常必备：约 90 个结构化 JSON 返回的 ADB 工具（拉取 APK/SO、查看 `logcat`、端口转发、UI 截图） | 多台测试机同时插电脑时，务必在 `env` 中指定 `ADB_SERIAL`；需要更重度硬件/网络诊断可看 **[fullread/DeepADB](https://github.com/fullread/DeepADB)**。 | ⭐⭐⭐⭐⭐ |
| **[stass/lldb-mcp](https://github.com/stass/lldb-mcp)** | LLDB | ★ iOS / NDK 调试：连接 `debugserver` / `lldb-server` 下硬件断点、读写寄存器与回溯调用栈 | 另有约 40 个工具的增强版 **[FYTJ/lldb-mcp-server](https://github.com/FYTJ/lldb-mcp-server)**；iOS 真机下断点前记得先用 `image list -o -f` 加上 ASLR 随机偏移！ | ⭐⭐⭐⭐ |
| **[joshuayoes/ios-simulator-mcp](https://github.com/joshuayoes/ios-simulator-mcp)** | `xcrun simctl` / IDB | macOS 下驱动 iOS 模拟器自动化点击、读取视图树与截图复现交互路径 | 跨端双平台自动化也可参考 **[mobile-next/mobile-mcp](https://github.com/mobile-next/mobile-mcp)**（同时支持 iOS 与 Android 真机/模拟器）。 | ⭐⭐⭐⭐ |
| **[duty1g/x64dbg-mcp-server](https://github.com/duty1g/x64dbg-mcp-server)** | x64dbg (Zig 原生插件) | Windows 端 PC 逆向、模拟器进程调试或脱壳辅助，零依赖单文件插件 | 社区同赛道还有 **[bromoket/x64dbg_mcp](https://github.com/bromoket/x64dbg_mcp)** 与 **[bivex/x64dbgMCP-Reworked](https://github.com/bivex/x64dbgMCP-Reworked)**。 | ⭐⭐⭐⭐ |

---

### 4.4 抓包拦截与移动安全扫描

| 项目仓库 | 核心引擎 | 适用场景 | 实战避坑提醒（必看） | 推荐度 |
| :--- | :--- | :--- | :--- | :---: |
| **[snapspecter/mitmproxy-mcp](https://github.com/snapspecter/mitmproxy-mcp)** | mitmproxy | ★ 协议逆向主力：让 AI 实时筛选抓包流、比对多次请求 Header 差异（快速揪出 `sign` / `nonce` / `token` 变化字段）并重放测试 | 离线分析 `.mitm` 抓包存档也可搭配轻量版 **[u33pk/mitmproxy-mcp](https://github.com/u33pk/mitmproxy-mcp)**；抓包流里含超大图片/视频响应时务必按域名过滤，防止撑爆上下文。 | ⭐⭐⭐⭐⭐ |
| **[PortSwigger/mcp-server](https://github.com/PortSwigger/mcp-server)** | Burp Suite 官方 | PortSwigger 官方出品的 BApp MCP 扩展，稳定连接 Proxy History 与 Repeater | 重度 Burp Suite Pro 玩家若需调用扫描器与 60+ 深度 API，可对比 **[Den-Sec/burp-mcp](https://github.com/Den-Sec/burp-mcp)** 或 **[Cyreslab-AI/burpsuite-mcp-server](https://github.com/Cyreslab-AI/burpsuite-mcp-server)**。 | ⭐⭐⭐⭐⭐ |
| **[SecFathy/APktool-MCP](https://github.com/SecFathy/APktool-MCP)** | Apktool | 快速解包 Android 资源文件、`res/xml/network_security_config.xml` 与 Smali 代码检索 | 修改重打包前先看是否存在 V2/V3 签名强校验。 | ⭐⭐⭐⭐ |
| **[plur1bu5/mobsf-mcp](https://github.com/plur1bu5/mobsf-mcp)** | MobSF | 自动化执行 APK / IPA 静态合规与漏洞初筛（硬编码密钥、导出组件、不安全加密模式） | 适合接包后的前 5 分钟全局体检报告生成。 | ⭐⭐⭐⭐ |

---

### 4.5 综合 AI 逆向工作流与社区索引

- **[morluto/rea](https://github.com/morluto/rea)**（Reverse Engineer Anything）：统一编排静态与动态引擎的 AI 逆向 CLI 与闭环工作流。
- **[Masriyan/Claude-Code-CyberSecurity-Skill](https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill)** & **[wshobson/agents](https://github.com/wshobson/agents)**：涵盖 ELF/PE/Mach-O 通用二进制模式分析的开源 Agent Skills 参考库。
- **[zhuyansen/awesome-ai-reverse-engineering](https://github.com/zhuyansen/awesome-ai-reverse-engineering)** & **[crowdere/Awesome-RE-MCP](https://github.com/crowdere/Awesome-RE-MCP)**：泛二进制安全方向的英文社区索引。

---

## 五、按场景拆分的一键 MCP 配置模板（`configs/`）

**强烈不建议把十几个 MCP 同时塞进一个配置文件！** 本仓库在 [`./configs/`](./configs/) 下为你准备了三套经过精简验证的配置模板，按当前任务复制对应文件到你的客户端 `mcp_config.json` 即可：

1. **安卓逆向黄金 5 件套** 👉 [`configs/mcp_config.android-re.json`](./configs/mcp_config.android-re.json)
   - `jadx-mcp-server`（Java 层检索）+ `ida-pro-mcp`（SO 层分析）+ `frida-mobile-mcp`（动态 Hook）+ `adbmcp`（真机控制）+ `mitmproxy-mcp`（抓包比对）。
2. **iOS 逆向黄金 6 件套** 👉 [`configs/mcp_config.ios-re.json`](./configs/mcp_config.ios-re.json)
   - `ida-pro-mcp` + `GhidraMCP` + `frida-mobile-mcp` + `lldb-mcp`（真机动态调试）+ `ios-simulator-mcp` + `mitmproxy-mcp`。
3. **全量参考配置字典** 👉 [`configs/mcp_config.full.json`](./configs/mcp_config.full.json)
   - 汇总全部主流逆向 MCP 启动参数供查阅裁剪。

---

## 六、实战总结：AI + MCP 辅助逆向的 5 大铁律

1. **单次对话挂载 MCP 不超过 5 个**：每多挂一个包含 40+ 工具的 MCP，每轮对话就会多消耗数千至上万 Token，且模型选错工具的概率成倍上升。**Skill（按需加载不占内存）常驻开启，MCP 按安卓/iOS 场景切换。**
2. **先判壳与加密，再跑静态反编译**：安卓先看自定义 `Application` 壳与 `.init_array` 字符串解密，iOS 必先跑 `otool -l` 确认 `cryptid == 0`。没脱壳前让 AI 读伪代码纯属浪费额度。
3. **遇到 OLLVM 平坦化立刻停调 `decompile`**：几百个分支的 `while-switch` 状态机不要硬塞给大模型猜逻辑——先用 Frida Hook 锁定函数入参与返回值，再用 **Unidbg + `trace-ui` MCP** 从结果做逆向污点追踪。
4. **用结构化 Skill 锁死 Frida 17 语法**：开启本仓库的 `android-frida-hook` / `ios-macho-re`，强制模型使用 `NativePointer` 实例方法（`p.readUtf8String()`）并遍历 `.overloads`，脚本一次跑通率可从不到 40% 提升至 90% 以上。
5. **人定底层破防锚点，AI 接管体力活**：绕过内核级风控、改机检测、定制虚拟化壳与反 Frida 线程靠人的实战经验突防；突防之后，几百个接口字段比对、AES/HMAC/Protobuf 协议代码还原全部交给 MCP 5 倍速收尾。

---

## 七、维护者与交流渠道

本仓库由 **沐阳（[@muyang520](https://github.com/muyang520)）** 长期维护与实测更新：

- **Bilibili**：[space.bilibili.com/439348342](https://space.bilibili.com/439348342)
- **YouTube**：[@muyang520](https://www.youtube.com/@muyang520)
- **X (Twitter)**：[@muyang9459486](https://x.com/muyang9459486)
- **Medium / Dev.to**：[@muyang520](https://medium.com/@muyang520) · [dev.to/muyang](https://dev.to/muyang)
- **微信公众号**：`沐阳逆向学习` ｜ **交流微信**：`Ays971124`

> 如果这个仓库帮你省下了配环境和排坑的时间，欢迎点一颗 **Star ⭐** 支持持续更新！也欢迎阅读 [贡献指南](./CONTRIBUTING.md) 提交 Issue 或 PR 补充你实测好用的逆向 MCP 与 Skill。

<p align="center">
  <a href="https://star-history.com/#muyang520/awesome-mobile-re-mcp-skills&Date">
    <img src="https://api.star-history.com/svg?repos=muyang520/awesome-mobile-re-mcp-skills&type=Date" width="680" alt="Star History Chart" />
  </a>
</p>

---

## 八、合规与免责声明

本仓库收录的所有开源工具、配置模板及 `SKILL.md` 工作流**仅限用于合法授权的安全测试、企业自有应用防御加固审计、学术研究及 CTF 竞赛**。使用者必须严格遵守所在地法律法规（包括但不限于《中华人民共和国网络安全法》《数据安全法》及相关司法解释），严禁将相关技术用于任何未经授权的抓包、脱壳、数据爬取或破坏计算机信息系统行为，一切违规使用后果由使用者自行承担。
