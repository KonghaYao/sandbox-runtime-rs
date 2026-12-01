#!/bin/sh
# 宿主仓库只读挂载；构建、oracle 生成和原始结果均留在容器 /work 副本。
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
docker run --rm --privileged -v "$repo:/src:ro" srt-linux-oracle bash -c '
  set -eu
  export PATH=/usr/local/cargo/bin:$PATH
  cp -a /src /work
  if [ -f /work/Cargo.toml ]; then cd /work; else cd /work/src; fi
  rustup component add rustfmt clippy
  cargo fmt --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo build -p srt --release --locked
  # libseccomp 仅用于编译原有 TS/C oracle；Rust 无此依赖。
  apt-get update -qq
  apt-get install -y -qq libseccomp-dev
  bun vendor/seccomp/build.ts
  python3 xtask/phase5b/e2e.py
'
