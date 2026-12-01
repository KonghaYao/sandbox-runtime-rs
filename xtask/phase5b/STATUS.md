# Phase 5b 当前状态

**PARTIAL：P2 外部失效 helper 修复完成；完整 TS 等价/默认 proc 隔离不宣称完成。**

- 缺失 applyPath 回退 current_exe + `--srt-apply-seccomp`，容器实测 socket(AF_UNIX)=EPERM；不再 rc0 + socket OK。
- 存在但不可执行返回 rc126 + Permission denied，目标不执行；fake exit 7 原样传播，正常外部 helper 过滤有效。
- 普通/multicall 均覆盖上述四类，共 8 个安全场景全部成立。缺失 multicall 按本轮要求回退内置 helper；当前 TS 原路径执行返回 rc127，是已记录的行为差异，未假报等价。
- macOS：fmt/clippy/default parallel workspace tests/locked release 均成功；65 个唯一顶层测试，0 failed/ignored。
- Linux aarch64 privileged 容器：同套检查成功；73 个唯一顶层测试，0 failed/ignored；seccomp 集成 5/5。
- TS/C 差分 92 项：86 PASS / 6 DIFF；79 个有 TS 对照 PASS、7 个 Rust-only PASS。原始结果：`testdata/phase5b-results.json`，详情：`xtask/phase5b/REPORT.md`。

## 保留项

1. **默认 /proc：环境限制、双方一致**。C 明确定义 fresh proc mount EPERM 可继续，本轮不改 Rust 语义；默认容器拓扑双方可见外层 bwrap/socat，4 项隔离断言失败。`enableWeakerNestedSandbox=true` 时双方可真正隔离，只见 inner PID1 + worker。本轮两组 weaker proc 回归 PASS。
2. **P3 seccomp 故障诊断**：errno 后缀已对齐，unshare/mount/dumpable/ambient 四项精确对照 PASS；seccomp 安装失败仍有 Rust 父子就绪握手诊断与 C 调用标签差异，保留以免为匹配文案改安全同步机制，目标均不执行。
3. 缺失 multicall 的 TS rc127 / Rust 内置回退差异见报告；需要完全等价时由调用方裁决，不修改 TS。
4. observer 仍显式不支持；非 aarch64 运行时、完整 ptrace/Phase 5a 矩阵未在本轮复验。

本状态文件位于用户允许的 `xtask/`；未修改 `.peri/plans/STATUS.md`。未修改 TS，未执行 git add/commit/config，未修改 `/tmp` 下他人脚本。
