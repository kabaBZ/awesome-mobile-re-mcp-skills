#!/usr/bin/env python3
"""Cross-Platform One-Click Installer & Local RE Toolchain Doctor (`install.py`).

Installs the 8 Mobile Reverse Engineering Agent Skills into Claude Code, Google Antigravity,
Cursor, Windsurf, Codex, or any project workspace, and checks local RE / MCP prerequisites.

Usage:
    python install.py --doctor
    python install.py --list
    python install.py --target claude
    python install.py --target antigravity
    python install.py --target workspace --dir /path/to/project
    python install.py --target all
"""
import argparse
import os
import platform
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
SKILLS_SRC = os.path.join(REPO_ROOT, "skills")

TOOLCHAIN_CHECKS = [
    ("python", ["python", "--version"], "Core runtime for stdlib RE triage scripts & MCP servers"),
    ("uv", ["uv", "--version"], "Fast Python runner (`uvx`) for GhidraMCP / jadx-ai-mcp / mitmproxy-mcp"),
    ("npx", ["npx", "--version"], "Node runner for frida-mobile-mcp / ios-simulator-mcp"),
    ("adb", ["adb", "version"], "Android Debug Bridge (`adbmcp` & device file/port forwarding)"),
    ("frida", ["frida", "--version"], "Dynamic instrumentation CLI (ensure host major version == frida-server!)"),
    ("jadx", ["jadx", "--version"], "Android DEX-to-Java decompiler"),
    ("mitmproxy", ["mitmdump", "--version"], "HTTPS interception engine (`>= 12.3.0` required for `--emudhra`)"),
    ("radare2", ["r2", "-v"], "Fast binary header/xref analyzer (`r2pm -Uci r2mcp`)"),
]


def discover_skills():
    if not os.path.isdir(SKILLS_SRC):
        return []
    out = []
    for name in sorted(os.listdir(SKILLS_SRC)):
        md = os.path.join(SKILLS_SRC, name, "SKILL.md")
        if os.path.isfile(md):
            out.append(name)
    return out


def run_doctor():
    print(f"=== Mobile RE × AI Environment Doctor ({platform.system()} {platform.release()}) ===\n")
    found_count = 0
    for name, cmd, purpose in TOOLCHAIN_CHECKS:
        exe = shutil.which(cmd[0])
        if not exe and name == "python":
            exe = sys.executable
            cmd = [sys.executable, "--version"]
        if exe:
            try:
                proc = subprocess.run([exe] + cmd[1:], capture_output=True, text=True, timeout=5)
                ver_line = (proc.stdout or proc.stderr).strip().splitlines()[0][:56]
            except Exception:
                ver_line = "detected"
            print(f"  [OK]   {name:11s} -> {ver_line}")
            found_count += 1
        else:
            print(f"  [MISS] {name:11s} -> Not in PATH ({purpose})")

    skills = discover_skills()
    print(f"\n  [REPO] Bundled Skills Ready: {len(skills)} ({', '.join(skills)})")
    print(f"  [SUM]  {found_count}/{len(TOOLCHAIN_CHECKS)} optional external CLI tools detected in PATH.\n")
    return 0


def copy_skills_into(dest_skills_dir, dry_run=False):
    skills = discover_skills()
    if not dry_run:
        os.makedirs(dest_skills_dir, exist_ok=True)
    for sk in skills:
        src = os.path.join(SKILLS_SRC, sk)
        dst = os.path.join(dest_skills_dir, sk)
        if dry_run:
            print(f"  [DRY-RUN] Would copy {src} -> {dst}")
        else:
            if os.path.exists(dst):
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
            print(f"  [INSTALLED] {sk:28s} -> {dst}")


def install_antigravity_plugin(home, dry_run=False):
    plugin_dst = os.path.join(home, ".gemini", "config", "plugins", "awesome-mobile-re-mcp-skills")
    if dry_run:
        print(f"  [DRY-RUN] Would install Antigravity plugin -> {plugin_dst}")
        return
    os.makedirs(os.path.dirname(plugin_dst), exist_ok=True)
    if os.path.exists(plugin_dst):
        shutil.rmtree(plugin_dst)
    ignore = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv")
    shutil.copytree(REPO_ROOT, plugin_dst, ignore=ignore)
    print(f"  [INSTALLED] Antigravity Plugin Bundle -> {plugin_dst}")


def main():
    parser = argparse.ArgumentParser(description="Install Mobile RE Agent Skills or diagnose local RE toolchain.")
    parser.add_argument("--doctor", action="store_true", help="Check local Reverse Engineering & MCP prerequisites")
    parser.add_argument("--list", action="store_true", help="List all bundled Mobile RE skills")
    parser.add_argument(
        "--target",
        choices=["claude", "antigravity", "workspace", "all"],
        help="Target agent environment to install into",
    )
    parser.add_argument("--dir", default=".", help="Project directory when using `--target workspace`")
    parser.add_argument("--dry-run", action="store_true", help="Preview file operations without writing")
    args = parser.parse_args()

    if args.list:
        for idx, sk in enumerate(discover_skills(), 1):
            print(f"{idx}. {sk}")
        return

    if args.doctor:
        raise SystemExit(run_doctor())

    if not args.target:
        parser.print_help()
        return

    home = os.path.expanduser("~")
    if args.target in ("claude", "all"):
        copy_skills_into(os.path.join(home, ".claude", "skills"), dry_run=args.dry_run)
    if args.target in ("antigravity", "all"):
        install_antigravity_plugin(home, dry_run=args.dry_run)
    if args.target == "workspace":
        ws_skills = os.path.join(os.path.abspath(args.dir), ".agents", "skills")
        copy_skills_into(ws_skills, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
