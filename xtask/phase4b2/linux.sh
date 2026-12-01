#!/bin/sh
# 源树只读挂载；所有容器构建产物与生成结果留在容器副本。
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
docker run --rm --privileged -v "$repo:/src:ro" srt-linux-oracle bash -c '
set -eu
export PATH=/usr/local/cargo/bin:$PATH
mkdir -p /work
cd /src
tar --exclude=./target --exclude=./node_modules --exclude=./.git --exclude=./.peri -cf - . | tar -xf - -C /work
cd /work
ln -s /src/node_modules node_modules
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build -p srt --release --locked
SRT_BIN=/work/target/release/srt PYTHONDONTWRITEBYTECODE=1 python3 xtask/phase4b2/diff.py
'
