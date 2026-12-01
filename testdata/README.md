# 测试数据

此目录仅保存 Rust 测试使用的静态输入，不保存运行日志或结果报告。

- `ts-golden/cli.json`：上游 TS CLI 的输出与退出码。
- `ts-golden/config.json`：配置校验行为。
- `ts-golden/rules.json`：路径、域名及规则转换行为。
- `ts-golden/json-boundaries.json`：JSON 输入边界行为。
- `ts-golden/phase1-node-regressions.json`：以 Node 运行上游 CLI 得到的参数解析回归用例。
- `phase5b-probe.py`：Linux seccomp 回归探针，由 `crates/srt/tests/linux_seccomp.rs` 调用，检查系统调用过滤、线程、进程可见性及环境清理；需要 Python 3，仅适用于 Linux x86_64/arm64。

在仓库根目录运行 `cargo test --workspace --locked` 即可使用这些数据；读取 golden 不需要 Node 或 Bun。

如需更新 TS 基准，先安装根 `package.json` 的依赖，并准备 Bun 与符合其 `engines` 要求的 Node，再运行 `cargo run -p xtask --locked -- gen-golden`。该命令通过 `xtask/generate.ts` 生成前四份 JSON。Node CLI 回归语料由 `xtask/phase1-final.py` 的 `--node-bundle` 与 `--save-golden` 选项生成（参数见脚本）；生成后需审查差异并重新运行 Rust 测试。seccomp 探针是手工维护的测试输入，不是生成的结果文件。
