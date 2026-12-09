#!/usr/bin/env python3
"""
greendpi_github_sync.py — Single-script zero-dependency GitHub CI/CD & Permanent Release manager
for GreenDPI Circumvention (ShinraBanshouNoRyuushin/GreenDPI-Circumvention).

Commands:
  python3 greendpi_github_sync.py status
  python3 greendpi_github_sync.py publish --version v4.8.1 --message "Release v4.8.1"
  python3 greendpi_github_sync.py pull-release --dest ./GreenDPI_Latest
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
import zipfile

UA = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
DEFAULT_REPO = "ShinraBanshouNoRyuushin/GreenDPI-Circumvention"
DEFAULT_BRANCH = "Master"


def load_token_cfg(path: str) -> dict:
    if not os.path.isfile(path):
        raise SystemExit(f"Token config not found: {path}")
    return json.load(open(path, "r", encoding="utf-8"))


def gh_api(url: str, token: str = None, method: str = "GET", payload: dict = None) -> dict:
    hdrs = {"Accept": "application/vnd.github+json", "User-Agent": UA}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def detect_version() -> str:
    src = open("src/main_gui.cpp", "r", encoding="utf-8", errors="replace").read()
    m = re.search(r"GreenTunnel Studio C\+\+ (v\d+\.\d+\.\d+)", src)
    return m.group(1) if m else "v4.8.1"


def cmd_status(args):
    repo = args.repo
    rel = gh_api(f"https://api.github.com/repos/{repo}/releases/latest")
    runs = gh_api(f"https://api.github.com/repos/{repo}/actions/runs?per_page=3")
    print(f"Repository     : {repo}")
    print(f"Latest Release : {rel.get('tag_name')} ({rel.get('html_url')})")
    for a in rel.get("assets", []):
        print(f"  Asset: {a['name']} ({a['size']:,} bytes) -> {a['browser_download_url']}")
    print("Recent CI Runs :")
    for r in runs.get("workflow_runs", []):
        print(f"  #{r['run_number']} {r['name']} | status={r['status']} conclusion={r['conclusion']} | {r['html_url']}")


def cmd_pull_release(args):
    repo = args.repo
    rel = gh_api(f"https://api.github.com/repos/{repo}/releases/latest")
    asset = next((a for a in rel.get("assets", []) if a["name"].endswith("_Win64.zip")), None)
    if not asset:
        raise SystemExit("No Win64 release zip found.")
    os.makedirs(args.dest, exist_ok=True)
    tmp_zip = os.path.join(args.dest, asset["name"])
    req = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r, open(tmp_zip, "wb") as f:
        f.write(r.read())
    sha = hashlib.sha256(open(tmp_zip, "rb").read()).hexdigest()
    print(f"Downloaded {asset['name']} ({os.path.getsize(tmp_zip):,} bytes, sha256={sha})")
    with zipfile.ZipFile(tmp_zip, "r") as zf:
        assert zf.testzip() is None, "Corrupt ZIP!"
        for m in zf.namelist():
            if m.endswith(".ini") or m.endswith(".log"):
                continue  # Preserve local user config/logs on update
            zf.extract(m, args.dest)
    os.remove(tmp_zip)
    print(f"Extracted cleanly into {args.dest}")


def cmd_publish(args):
    cfg = load_token_cfg(args.token_file)
    repo = args.repo or cfg.get("repo", DEFAULT_REPO)
    branch = args.branch or cfg.get("branch", DEFAULT_BRANCH)
    ver = args.version or detect_version()
    msg = args.message or f"Release {ver}"
    subprocess.run(["git", "add", "-A"], check=True)
    subprocess.run(["git", "commit", "-m", msg], check=False)
    subprocess.run(["git", "tag", "-f", ver], check=True)
    remote_url = f"https://x-access-token:{cfg['token']}@github.com/{repo}.git"
    subprocess.run(["git", "push", remote_url, f"HEAD:{branch}"], check=True)
    subprocess.run(["git", "push", remote_url, f"refs/tags/{ver}", "--force"], check=True)
    print(f"Published {ver} to {repo} ({branch})!")


def main():
    ap = argparse.ArgumentParser(description="GreenDPI Circumvention GitHub Sync & Release CLI")
    ap.add_argument("--repo", default=DEFAULT_REPO)
    ap.add_argument("--branch", default=DEFAULT_BRANCH)
    ap.add_argument("--token-file", default="github_token.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p_pub = sub.add_parser("publish")
    p_pub.add_argument("--version", default="")
    p_pub.add_argument("--message", default="")
    p_pull = sub.add_parser("pull-release")
    p_pull.add_argument("--dest", default="./GreenDPI_Circumvention")
    args = ap.parse_args()
    if args.cmd == "status":
        cmd_status(args)
    elif args.cmd == "publish":
        cmd_publish(args)
    elif args.cmd == "pull-release":
        cmd_pull_release(args)


if __name__ == "__main__":
    main()
