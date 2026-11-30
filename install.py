#!/usr/bin/env python3
"""Cross-Platform Safe Installer, Multi-Client MCP Config Generator & Strict Doctor (`install.py`).

Capabilities:
1. Safe non-destructive Skill/Plugin installation (SHA-256 diff check, timestamped backup, atomic swap)
2. Multi-client MCP config generator (`claude`, `antigravity`, `cursor`, `vscode`, `codex` TOML) backed by `configs/dependencies.lock.json`
3. Version-aware toolchain Doctor (`--strict`, Node/Python engine checks, Frida device parity, and JSON-RPC 2.0 MCP stdio smoke test)

Usage:
    python install.py --doctor [--profile android-re] [--strict] [--smoke-mcp] [--json]
    python install.py --render-mcp --profile android-re --client claude|vscode|codex [--auto-device] [--output FILE]
    python install.py --target claude|antigravity|workspace|all [--force] [--dry-run]
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
SKILLS_SRC = os.path.join(REPO_ROOT, "skills")
LOCKFILE_PATH = os.path.join(REPO_ROOT, "configs", "dependencies.lock.json")


def load_lockfile():
    with open(LOCKFILE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def discover_skills():
    if not os.path.isdir(SKILLS_SRC):
        return []
    return [
        name
        for name in sorted(os.listdir(SKILLS_SRC))
        if os.path.isfile(os.path.join(SKILLS_SRC, name, "SKILL.md"))
    ]


def parse_semver(text):
    if not text:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def check_min_version(actual_tuple, min_tuple):
    if actual_tuple is None:
        return False
    return actual_tuple >= min_tuple


def probe_tool(binary_candidates, args, min_ver=None):
    exe = None
    for cand in binary_candidates:
        exe = shutil.which(cand)
        if exe:
            break
    if not exe and "python" in binary_candidates:
        exe = sys.executable

    if not exe:
        return {"present": False, "ok": False, "version": None, "detail": "Not found in PATH"}

    try:
        proc = subprocess.run([exe] + args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
        raw_out = (proc.stdout or proc.stderr or "").strip()
        first_line = raw_out.splitlines()[0][:72] if raw_out else ""
        if proc.returncode != 0:
            return {
                "present": True,
                "ok": False,
                "version": None,
                "detail": f"Exited with code {proc.returncode}: {first_line}",
            }
        ver = parse_semver(raw_out)
        if min_ver and not check_min_version(ver, min_ver):
            min_str = ".".join(map(str, min_ver))
            return {
                "present": True,
                "ok": False,
                "version": ver,
                "detail": f"Version {first_line} < required >={min_str}",
            }
        return {"present": True, "ok": True, "version": ver, "detail": first_line or "OK"}
    except Exception as exc:
        return {"present": True, "ok": False, "version": None, "detail": f"Probe error: {exc}"}


def detect_connected_adb_devices():
    adb_exe = shutil.which("adb")
    if not adb_exe:
        return []
    try:
        proc = subprocess.run([adb_exe, "devices"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5)
        if proc.returncode != 0:
            return []
        serials = []
        for line in proc.stdout.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 2 and parts[1] == "device":
                serials.append(parts[0])
        return serials
    except Exception:
        return []


def check_frida_device_parity(host_frida_ver):
    if not host_frida_ver:
        return None
    serials = detect_connected_adb_devices()
    if not serials:
        return {"status": "skipped", "detail": "No active Android ADB device attached"}
    adb_exe = shutil.which("adb")
    try:
        proc = subprocess.run(
            [adb_exe, "-s", serials[0], "shell", "/data/local/tmp/frida-server --version 2>/dev/null || su -c '/data/local/tmp/frida-server --version' 2>/dev/null"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        dev_ver = parse_semver(proc.stdout)
        if not dev_ver:
            return {"status": "info", "detail": f"Device {serials[0]} attached (default /data/local/tmp/frida-server not queried)"}
        if dev_ver[0] != host_frida_ver[0]:
            return {
                "status": "mismatch",
                "detail": f"MAJOR MISMATCH: host frida {host_frida_ver[0]}.x != device frida-server {dev_ver[0]}.x on {serials[0]}",
            }
        return {"status": "ok", "detail": f"Host & device ({serials[0]}) aligned on Frida {dev_ver[0]}.x"}
    except Exception as exc:
        return {"status": "info", "detail": str(exc)}


def run_mcp_stdio_smoke_test(command, args, env=None, timeout=12):
    """Perform a real Model Context Protocol JSON-RPC 2.0 `initialize` handshake over stdio."""
    exe = command if os.path.isfile(command) else shutil.which(command)
    if not exe:
        return {"ok": False, "detail": f"Executable not found: {command}"}

    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mobile-re-doctor", "version": "2.1.0"},
        },
    }
    try:
        proc = subprocess.Popen(
            [exe] + list(args),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=merged_env,
        )
        try:
            payload = json.dumps(init_req) + "\n"
            stdout_data, stderr_data = proc.communicate(input=payload, timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            return {"ok": False, "detail": f"Timed out after {timeout}s waiting for JSON-RPC initialize response"}

        for line in stdout_data.splitlines():
            line = line.strip()
            if line.startswith("{") and '"jsonrpc"' in line:
                resp = json.loads(line)
                if resp.get("id") == 1 and "result" in resp:
                    srv = resp["result"].get("serverInfo", {})
                    return {"ok": True, "detail": f"Handshake OK ({srv.get('name', 'mcp-server')} {srv.get('version', '')})".strip()}
        err_snip = (stderr_data or stdout_data or "").strip().splitlines()
        return {"ok": False, "detail": f"No valid JSON-RPC initialize result ({err_snip[0][:80] if err_snip else 'empty stdout'})"}
    except Exception as exc:
        return {"ok": False, "detail": f"Spawn error: {exc}"}


def internal_mcp_echo_server():
    """Minimal spec-compliant MCP stdio responder for deterministic CI & offline self-testing."""
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except Exception:
            continue
        if msg.get("method") == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": msg.get("id", 1),
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "muyang-re-selfcheck-mcp", "version": "2.1.0"},
                },
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            return 0
    return 0


def run_doctor(profile="android-re", strict=False, smoke_mcp=False, smoke_server=None, as_json=False):
    lock = load_lockfile()
    profile_servers = lock["profiles"].get(profile, lock["profiles"]["android-re"])

    # Compute strictest Node requirement across selected profile
    min_node = (20, 0, 0)
    for sname in profile_servers:
        s_req = lock["servers"][sname].get("requires", {}).get("node", "")
        parsed_req = parse_semver(s_req)
        if parsed_req and parsed_req > min_node:
            min_node = parsed_req

    checks = {
        "python": (["python", "python3"], ["--version"], (3, 8, 0), True),
        "uv": (["uv"], ["--version"], (0, 4, 0), True),
        "node": (["node"], ["--version"], min_node, any(lock["servers"][s]["command"] == "npx" for s in profile_servers)),
        "npx": (["npx"], ["--version"], (9, 0, 0), any(lock["servers"][s]["command"] == "npx" for s in profile_servers)),
        "adb": (["adb"], ["version"], (1, 0, 40), "adb" in profile_servers),
        "frida": (["frida"], ["--version"], (16, 0, 0), "frida" in profile_servers),
        "jadx": (["jadx"], ["--version"], (1, 4, 0), False),
        "mitmproxy": (["mitmdump"], ["--version"], (10, 0, 0), "mitmproxy-mcp" in profile_servers),
        "radare2": (["r2", "radare2"], ["-v"], (5, 8, 0), "radare2" in profile_servers),
    }

    results = {}
    required_failures = []
    for name, (bins, cargs, min_v, is_req) in checks.items():
        res = probe_tool(bins, cargs, min_ver=min_v)
        res["required_for_profile"] = is_req
        results[name] = res
        if is_req and not res["ok"]:
            required_failures.append(name)

    parity = check_frida_device_parity(results["frida"].get("version"))
    if parity and parity.get("status") == "mismatch":
        required_failures.append("frida-server-parity")

    smoke_results = {}
    if smoke_mcp:
        smoke_results["mcp_stdio_framing_selftest"] = run_mcp_stdio_smoke_test(
            sys.executable, [os.path.abspath(__file__), "--_internal-mcp-echo"]
        )
        if not smoke_results["mcp_stdio_framing_selftest"]["ok"]:
            required_failures.append("mcp_stdio_framing_selftest")

    if smoke_server:
        if smoke_server not in lock["servers"]:
            smoke_results[smoke_server] = {"ok": False, "detail": f"Unknown server '{smoke_server}' in lockfile"}
            required_failures.append(smoke_server)
        else:
            spec = lock["servers"][smoke_server]
            smoke_results[smoke_server] = run_mcp_stdio_smoke_test(spec["command"], spec["args"])
            if not smoke_results[smoke_server]["ok"]:
                required_failures.append(smoke_server)

    skills = discover_skills()
    overall_ok = len(required_failures) == 0

    report = {
        "ok": overall_ok,
        "profile": profile,
        "platform": f"{platform.system()} {platform.release()}",
        "bundled_skills_count": len(skills),
        "bundled_skills": skills,
        "checks": results,
        "frida_device_parity": parity,
        "mcp_smoke_tests": smoke_results,
        "failed_requirements": required_failures,
    }

    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"=== Mobile RE × AI Environment Doctor (profile={profile}, {report['platform']}) ===\n")
        for name, info in results.items():
            req_tag = "REQ" if info["required_for_profile"] else "OPT"
            status = "OK  " if info["ok"] else ("FAIL" if info["required_for_profile"] else "WARN")
            print(f"  [{status}] ({req_tag}) {name:10s} -> {info['detail']}")
        if parity:
            print(f"\n  [PARITY] Frida Host/Device -> {parity['detail']}")
        for sk_name, sk_info in smoke_results.items():
            st = "OK  " if sk_info["ok"] else "FAIL"
            print(f"  [{st}] (MCP) {sk_name:26s} -> {sk_info['detail']}")
        print(f"\n  [SKILLS] {len(skills)} bundled skills verified ({', '.join(skills)})")
        if required_failures:
            print(f"  [RESULT] Missing/incompatible profile requirements: {', '.join(required_failures)}")
        else:
            print(f"  [RESULT] All required dependencies for profile '{profile}' are ready.")

    if strict and not overall_ok:
        return 1
    return 0


def render_mcp_config(profile="android-re", client="claude", auto_device=False):
    lock = load_lockfile()
    if profile not in lock["profiles"]:
        raise ValueError(f"Unknown profile '{profile}'. Available: {', '.join(lock['profiles'])}")

    detected_serial = None
    if auto_device:
        serials = detect_connected_adb_devices()
        if serials:
            detected_serial = serials[0]

    server_names = lock["profiles"][profile]
    entries = {}
    for name in server_names:
        spec = lock["servers"][name]
        entry = {
            "command": spec["command"],
            "args": list(spec["args"]),
        }
        env_key = spec.get("device_env_key")
        if env_key and detected_serial:
            entry["env"] = {env_key: detected_serial}
        entries[name] = entry

    if client in ("claude", "antigravity", "cursor"):
        return json.dumps({"mcpServers": entries}, ensure_ascii=False, indent=2) + "\n"

    if client == "vscode":
        vs_servers = {}
        for name, ent in entries.items():
            obj = {"type": "stdio", "command": ent["command"], "args": ent["args"]}
            if "env" in ent:
                obj["env"] = ent["env"]
            vs_servers[name] = obj
        return json.dumps({"servers": vs_servers}, ensure_ascii=False, indent=2) + "\n"

    if client == "codex":
        lines = [
            f"# Generated from configs/dependencies.lock.json (profile: {profile})",
            "# Paste into ~/.codex/config.toml",
            "",
        ]
        for name, ent in entries.items():
            q_name = f'"{name}"' if "-" in name else name
            lines.append(f"[mcp_servers.{q_name}]")
            lines.append(f"command = {json.dumps(ent['command'])}")
            lines.append(f"args = {json.dumps(ent['args'])}")
            if "env" in ent:
                env_pairs = ", ".join(f"{k} = {json.dumps(v)}" for k, v in ent["env"].items())
                lines.append(f"env = {{ {env_pairs} }}")
            lines.append("")
        return "\n".join(lines)

    raise ValueError(f"Unsupported client '{client}'")


def hash_directory(root_dir, ignore_names=(".git", "__pycache__", ".venv")):
    manifest = {}
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in sorted(dirnames) if d not in ignore_names]
        for fn in sorted(filenames):
            if fn.endswith((".pyc", ".pyo")):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root_dir).replace("\\", "/")
            h = hashlib.sha256()
            with open(full, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            manifest[rel] = h.hexdigest()
    return manifest


def diff_manifests(src_manifest, dst_manifest):
    changed = []
    for rel, sha in src_manifest.items():
        if rel not in dst_manifest:
            changed.append(f"+ {rel}")
        elif dst_manifest[rel] != sha:
            changed.append(f"~ {rel}")
    for rel in dst_manifest:
        if rel not in src_manifest:
            changed.append(f"- {rel} (user-added file)")
    return changed


def safe_atomic_install_dir(src_dir, dst_dir, force=False, backup_root=None, dry_run=False):
    src_manifest = hash_directory(src_dir)
    if os.path.exists(dst_dir):
        dst_manifest = hash_directory(dst_dir)
        diffs = diff_manifests(src_manifest, dst_manifest)
        if not diffs:
            print(f"  [UP-TO-DATE] {dst_dir} (SHA-256 identical)")
            return True
        if not force:
            print(f"  [CONFLICT] Existing directory differs at {dst_dir} ({len(diffs)} file(s)):")
            for d in diffs[:8]:
                print(f"             {d}")
            print("             Refusing destructive overwrite. Re-run with `--force` to back up and replace.")
            return False

    if dry_run:
        print(f"  [DRY-RUN] Would atomically install {src_dir} -> {dst_dir}")
        return True

    parent = os.path.dirname(os.path.abspath(dst_dir))
    os.makedirs(parent, exist_ok=True)
    staging_parent = tempfile.mkdtemp(prefix=".staging_re_skills_", dir=parent)
    staging_target = os.path.join(staging_parent, "payload")
    try:
        ignore = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv")
        shutil.copytree(src_dir, staging_target, ignore=ignore)
        if os.path.exists(dst_dir):
            ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            # Default backups outside active skills/plugins discovery roots to prevent duplicate plugin IDs
            bak_base = backup_root if backup_root else os.path.join(tempfile.gettempdir(), "mobile-re-skills-backups")
            os.makedirs(bak_base, exist_ok=True)
            bak_path = os.path.join(bak_base, f"{os.path.basename(dst_dir)}.backup-{ts}")
            try:
                os.replace(dst_dir, bak_path)
                os.replace(staging_target, dst_dir)
                print(f"  [BACKUP]    Saved previous version -> {bak_path}")
                print(f"  [INSTALLED] {dst_dir}")
                return True
            except PermissionError:
                # Windows IDE directory-watcher lock fallback: copy backup + per-file atomic os.replace
                shutil.copytree(dst_dir, bak_path, ignore=ignore)
                print(f"  [BACKUP]    Saved previous version -> {bak_path}")
                dst_manifest = hash_directory(dst_dir)
                for rel in src_manifest:
                    s_file = os.path.join(staging_target, *rel.split("/"))
                    d_file = os.path.join(dst_dir, *rel.split("/"))
                    os.makedirs(os.path.dirname(d_file), exist_ok=True)
                    os.replace(s_file, d_file)
                for rel in dst_manifest:
                    if rel not in src_manifest:
                        stale = os.path.join(dst_dir, *rel.split("/"))
                        if os.path.isfile(stale):
                            os.remove(stale)
                print(f"  [INSTALLED] {dst_dir} (in-place atomic file sync)")
                return True
        os.replace(staging_target, dst_dir)
        print(f"  [INSTALLED] {dst_dir}")
    except OSError as exc:
        print(f"  [ERROR] Failed installing to {dst_dir}: {exc}", file=sys.stderr)
        return False
    finally:
        if os.path.exists(staging_parent):
            shutil.rmtree(staging_parent, ignore_errors=True)
    return True


def install_skills_collection(dest_skills_root, force=False, backup_root=None, dry_run=False):
    if not dry_run:
        os.makedirs(dest_skills_root, exist_ok=True)
    all_ok = True
    for sk in discover_skills():
        ok = safe_atomic_install_dir(
            os.path.join(SKILLS_SRC, sk),
            os.path.join(dest_skills_root, sk),
            force=force,
            backup_root=backup_root,
            dry_run=dry_run,
        )
        if not ok:
            all_ok = False
    return all_ok


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Safe installer, multi-client MCP renderer, and toolchain doctor.")
    parser.add_argument("--_internal-mcp-echo", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--doctor", action="store_true", help="Diagnose local RE & MCP version prerequisites")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any required doctor check fails")
    parser.add_argument("--smoke-mcp", action="store_true", help="Run JSON-RPC 2.0 MCP stdio handshake smoke test")
    parser.add_argument("--smoke-server", help="Optional lockfile server name to live-handshake via stdio")
    parser.add_argument("--json", action="store_true", help="Output structured JSON for --doctor")
    parser.add_argument("--list", action="store_true", help="List all bundled Mobile RE skills")

    parser.add_argument("--render-mcp", action="store_true", help="Render pinned MCP config for a target client")
    parser.add_argument(
        "--profile",
        default="android-re",
        choices=["android-re", "ios-re", "so-ollvm-crypto", "full"],
        help="MCP profile name (default: android-re)",
    )
    parser.add_argument(
        "--client",
        default="claude",
        choices=["claude", "antigravity", "cursor", "vscode", "codex"],
        help="Target MCP client config schema (default: claude)",
    )
    parser.add_argument("--auto-device", action="store_true", help="Inject connected ADB device serial into config")
    parser.add_argument("--output", help="Write rendered MCP config to file instead of stdout")

    parser.add_argument(
        "--target",
        choices=["claude", "antigravity", "workspace", "all"],
        help="Install bundled skills/plugin into target agent environment",
    )
    parser.add_argument("--dir", default=".", help="Workspace root when using `--target workspace`")
    parser.add_argument("--force", action="store_true", help="Back up and atomically replace modified target dirs")
    parser.add_argument("--backup-dir", help="Custom directory to store `.backup-<timestamp>` archives")
    parser.add_argument("--dry-run", action="store_true", help="Preview installation without writing")
    args = parser.parse_args()

    if args._internal_mcp_echo:
        raise SystemExit(internal_mcp_echo_server())

    if args.list:
        for idx, sk in enumerate(discover_skills(), 1):
            print(f"{idx}. {sk}")
        return

    if args.render_mcp:
        rendered = render_mcp_config(profile=args.profile, client=args.client, auto_device=args.auto_device)
        if args.output:
            out_abs = os.path.abspath(args.output)
            os.makedirs(os.path.dirname(out_abs), exist_ok=True)
            with open(out_abs, "w", encoding="utf-8", newline="\n") as f:
                f.write(rendered)
            print(f"[RENDERED] {args.client} ({args.profile}) -> {out_abs}")
        else:
            sys.stdout.write(rendered)
        return

    if args.doctor:
        raise SystemExit(
            run_doctor(
                profile=args.profile,
                strict=args.strict,
                smoke_mcp=args.smoke_mcp,
                smoke_server=args.smoke_server,
                as_json=args.json,
            )
        )

    if not args.target:
        parser.print_help()
        return

    home = os.path.expanduser("~")
    ok = True
    if args.target in ("claude", "all"):
        if not install_skills_collection(
            os.path.join(home, ".claude", "skills"),
            force=args.force,
            backup_root=args.backup_dir,
            dry_run=args.dry_run,
        ):
            ok = False
    if args.target in ("antigravity", "all"):
        plugin_dst = os.path.join(home, ".gemini", "config", "plugins", "awesome-mobile-re-mcp-skills")
        if not safe_atomic_install_dir(
            REPO_ROOT,
            plugin_dst,
            force=args.force,
            backup_root=args.backup_dir,
            dry_run=args.dry_run,
        ):
            ok = False
    if args.target == "workspace":
        ws_skills = os.path.join(os.path.abspath(args.dir), ".agents", "skills")
        if not install_skills_collection(
            ws_skills,
            force=args.force,
            backup_root=args.backup_dir,
            dry_run=args.dry_run,
        ):
            ok = False

    if not ok:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
