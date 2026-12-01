#!/usr/bin/env python3
"""Phase 6 本地检查：只在唯一 /tmp 副本构建，不改根 lock/vendor。"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("mode", choices=["macos", "linux", "windows"])
parser.add_argument("--export-lock", action="store_true")
args = parser.parse_args()
repo = Path(__file__).resolve().parents[2]
work = Path(tempfile.mkdtemp(prefix="srt-phase6-", dir="/tmp"))
source = work / "source"
shutil.copytree(repo, source, ignore=shutil.ignore_patterns("target", "node_modules", ".git"))
log_dir = work / "logs"
log_dir.mkdir()
env = dict(os.environ)
if args.mode == "windows":
    # 跟随仓库 rust-toolchain.toml（1.98.1）：镜像只在 1.98.1 安装了 x86_64-pc-windows-gnu target。
    env.pop("RUSTUP_TOOLCHAIN", None)
    env["CC_x86_64_pc_windows_gnu"] = "x86_64-w64-mingw32-gcc"
    env["AR_x86_64_pc_windows_gnu"] = "x86_64-w64-mingw32-ar"
    env["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"] = "x86_64-w64-mingw32-gcc"
results = []

def run(name, command):
    print("RUN", " ".join(command), flush=True)
    p = subprocess.run(command, cwd=source, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = p.stdout.decode(errors="replace")
    (log_dir / f"{name}.log").write_text(text)
    print(text, end="", flush=True)
    count = sum(int(n) for n, failed, filtered in re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; \d+ ignored; \d+ measured; (\d+) filtered out", text) if filtered == "0")
    results.append({"check": name, "command": command, "exit": p.returncode, "tests": count})
    return p.returncode == 0

# 原仓库 lock 的缺口显式记录；失败不代替副本构建。
run("original-lock", ["cargo", "build", "-p", "srt", "--release", "--locked"])
# Cargo 仅在副本更新 lock。
prepared = True
candidate = repo / "testdata" / "phase6" / "Cargo.lock.candidate"
if candidate.is_file():
    shutil.copyfile(candidate, source / "Cargo.lock")
if args.mode == "windows":
    checks = [
        ("check", ["cargo", "check", "-p", "srt", "--target", "x86_64-pc-windows-gnu"]),
        ("build", ["cargo", "build", "-p", "srt", "--target", "x86_64-pc-windows-gnu", "--release"]),
    ]
else:
    checks = [
        ("fmt", ["cargo", "fmt", "--check"]),
        ("clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]),
        ("test", ["cargo", "test", "--workspace"]),
        ("build", ["cargo", "build", "-p", "srt", "--release", "--locked"]),
    ]
# metadata 不保证更新 lock；先用 check 锁定后再执行 --locked。
prepared = run("prepare", ["cargo", "check", "-p", "srt"]) and prepared
success = prepared
for name, command in checks:
    success = run(name, command) and success
lock = source / "Cargo.lock"
report = {"platform": args.mode, "work": str(work), "results": results,
          "windows_runtime": "UNVERIFIED", "candidate_lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest()}
(work / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
if args.export_lock:
    destination = repo / "testdata" / "phase6"
    destination.mkdir(exist_ok=True)
    shutil.copyfile(lock, destination / "Cargo.lock.candidate")
    shutil.copyfile(work / "evidence.json", destination / f"{args.mode}-evidence.json")
    shutil.copytree(log_dir, destination / f"{args.mode}-logs", dirs_exist_ok=True)
print("EVIDENCE", work / "evidence.json", flush=True)
raise SystemExit(0 if success else 1)
