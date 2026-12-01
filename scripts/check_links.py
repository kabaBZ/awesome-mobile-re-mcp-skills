#!/usr/bin/env python3
"""External GitHub Link Auditor & Snapshot Generator (`scripts/check_links.py`).

Extracts all external GitHub repository URLs across `README.md`, `README_EN.md`,
`llms.txt`, and `configs/dependencies.lock.json`, verifies live HTTP status, and
writes a reproducible status snapshot to `configs/link_status_snapshot.json`
(and optional Markdown report).

Usage:
    python scripts/check_links.py --write-snapshot [--report link_report.md]
    python scripts/check_links.py --verify-snapshot
"""
import argparse
import concurrent.futures
import datetime
import json
import os
import re
import sys
import urllib.request


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAPSHOT_PATH = os.path.join(REPO_ROOT, "configs", "link_status_snapshot.json")
DOC_FILES = ["README.md", "README_EN.md", "llms.txt", "configs/dependencies.lock.json"]


def collect_external_github_repos():
    repos = set()
    for rel in DOC_FILES:
        full = os.path.join(REPO_ROOT, rel)
        if not os.path.isfile(full):
            continue
        with open(full, "r", encoding="utf-8") as f:
            txt = f.read()
        for m in re.findall(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", txt):
            cleaned = m.rstrip(".")
            if cleaned.endswith(".git"):
                cleaned = cleaned[:-4]
            if not cleaned.startswith("muyang520/"):
                repos.add(cleaned)
    return sorted(repos)


def check_one_repo(repo_slug):
    url = f"https://github.com/{repo_slug}"
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0 (Mobile-RE-Link-Auditor)"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return {"repo": repo_slug, "url": url, "status": resp.status, "ok": 200 <= resp.status < 400}
    except Exception as exc:
        return {"repo": repo_slug, "url": url, "status": 0, "ok": False, "error": str(exc)[:120]}


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Verify external GitHub links and maintain status snapshot.")
    parser.add_argument("--write-snapshot", action="store_true", help="Run live HTTP checks and update snapshot JSON")
    parser.add_argument("--verify-snapshot", action="store_true", help="Offline check that snapshot covers all current doc links")
    parser.add_argument("--report", help="Optional path to write Markdown link health report")
    args = parser.parse_args()

    current_repos = collect_external_github_repos()

    if args.verify_snapshot:
        if not os.path.isfile(SNAPSHOT_PATH):
            print(f"[ERROR] Snapshot missing: {SNAPSHOT_PATH}", file=sys.stderr)
            raise SystemExit(2)
        with open(SNAPSHOT_PATH, "r", encoding="utf-8") as f:
            snap = json.load(f)
        snap_map = {item["repo"]: item for item in snap.get("repositories", [])}
        missing = [r for r in current_repos if r not in snap_map]
        failing = [r for r, item in snap_map.items() if not item.get("ok")]
        if missing or failing:
            print(f"[FAIL] Snapshot drift: missing={missing}, failing={failing}", file=sys.stderr)
            raise SystemExit(1)
        print(f"[OK] Snapshot verified: {len(current_repos)} external repos accounted for (checked_at={snap.get('checked_at')})")
        return

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(check_one_repo, current_repos))

    ok_count = sum(1 for r in results if r["ok"])
    dead = [r for r in results if not r["ok"]]
    snapshot = {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_repositories": len(results),
        "healthy_count": ok_count,
        "dead_count": len(dead),
        "repositories": results,
    }

    if args.write_snapshot:
        with open(SNAPSHOT_PATH, "w", encoding="utf-8", newline="\n") as f:
            json.dump(snapshot, f, ensure_ascii=False, indent=2)
            f.write("\n")
        print(f"[SNAPSHOT] Wrote {SNAPSHOT_PATH} ({ok_count}/{len(results)} healthy)")

    if args.report:
        lines = [
            "# External Repository Link Health Report",
            "",
            f"- **Checked At (UTC)**: `{snapshot['checked_at']}`",
            f"- **Healthy**: `{ok_count} / {len(results)}`",
            f"- **Failed**: `{len(dead)}`",
            "",
            "| Repository | HTTP Status | Result |",
            "| :--- | :---: | :---: |",
        ]
        for r in results:
            lines.append(f"| `{r['repo']}` | `{r['status']}` | {'OK' if r['ok'] else 'FAIL'} |")
        with open(args.report, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")

    if dead:
        for d in dead:
            print(f"[DEAD] {d['repo']} -> {d.get('error', d['status'])}", file=sys.stderr)
        raise SystemExit(1)

    print(f"[OK] All {len(results)} external GitHub repositories returned a healthy HTTP status.")


if __name__ == "__main__":
    main()
