#!/bin/sh
# 必须由宿主执行；仓库只读挂载，所有构建产物和测试文件写入容器副本。
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
docker run --rm --privileged -v "$repo:/src:ro" srt-linux-oracle bash -c '
  export PATH=/usr/local/cargo/bin:$PATH
  cp -a /src /work
  if [ -f /work/Cargo.toml ]; then cd /work; else cd /work/src; fi
  rustup component add rustfmt clippy
  cargo fmt --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo build -p srt --release --locked
  python3 xtask/phase5a/e2e.py
'
