# Phase 5b 修复报告

结论：**PARTIAL（P2 修复完成，整体不宣称完全 TS 等价或完整 proc 隔离）**。显式失效 helper 不再静默降级到无 Unix 过滤。macOS/Linux 的 fmt、clippy、默认并行 workspace tests、locked release 构建均通过。容器真实 TS/C 差分 **92 项 = 86 PASS / 6 DIFF**，harness exit 1；原始结果完整保存在 `testdata/phase5b-results.json`。

本报告替代先前“显式失效路径警告禁用”的契约；该行为是本轮已修复的 P2，不再作为允许的降级。

## 变更文件

- `crates/srt-platform/src/linux/helper.rs`：仅路径缺失（metadata NotFound，含悬空 symlink）回退 current_exe + `--srt-apply-seccomp`；回退时移除外部 ARGV0。显式存在路径不再因不可执行返回 None，交给 shell 返回 rc126；其它 metadata 错误也不会静默禁用。内置入口不可读/不可执行时明确失败。
- `crates/srt-platform/src/linux/seccomp.rs`：故障注入 errno 文案改为 C 风格，不含 `(os error 13)`；不改过滤器、namespace、proc 或父子就绪握手语义。
- `crates/srt/tests/linux_seccomp.rs`：新增 1 个 Linux 集成测试，覆盖普通/multicall 各四类 helper（共 8 场景），断言 rc、socket、目标文件标记以及 rc126 的 Permission denied。
- `xtask/phase5b/e2e.py`：原有 2 个仅 Rust 的失效路径用例替换为 8 个真实 TS/Rust 对照；断言 code/stdout/stderr/tree，目标未执行由文件效果与 stdout 共同验证。
- `xtask/phase5b/REPORT.md`、`xtask/phase5b/STATUS.md`：本轮报告与阶段状态。
- `testdata/phase5b-results.json`：最终容器原始结果。

只修改/新增 `crates/`、`xtask/`、`testdata/`；未改 TS、根 manifest/lock 或 `.peri/`，未执行 git add/commit/config，未修改 `/tmp` 下他人脚本。现有 STATUS 在禁止修改的 `.peri/plans/STATUS.md`，所以本轮状态写入获准范围内 `xtask/phase5b/STATUS.md`。

## 外部 helper 逐项对照

以下均为同一 privileged Linux 容器实际运行 `bun src/cli.ts` 和 release Rust CLI。目标命令先写 `write/target-executed`，再执行 `socket(AF_UNIX)` 探针；失败场景文件不存在、stdout 为空。

| 场景 | TS | Rust 修复后 | 目标与过滤 | 对照 |
|---|---|---|---|---|
| 缺失 applyPath | rc0，EPERM（vendor 回退） | rc0，EPERM（内置回退） | 执行且过滤 | PASS |
| 不可执行 applyPath | rc126，Permission denied | rc126，Permission denied | 目标不执行，socket 不调用 | PASS |
| 伪造 helper exit 7 | rc7 | rc7 | 目标不执行，socket 不调用 | PASS |
| 正常外部 helper | rc0，EPERM | rc0，EPERM | 执行且过滤 | PASS |
| 缺失 applyPath + argv0 | rc127，No such file or directory | rc0，EPERM（内置回退，无 ARGV0） | TS 不执行；Rust 执行且过滤 | DIFF，遵循本轮第 3 条要求 |
| 不可执行 applyPath + argv0 | rc126，Permission denied | rc126，Permission denied | 目标不执行，socket 不调用 | PASS |
| 伪造 multicall exit 7 | rc7 | rc7 | 目标不执行，socket 不调用 | PASS |
| 正常外部 multicall | rc0，EPERM | rc0，EPERM | 执行且过滤，检查 ARGV0 | PASS |

**multicall 事实边界**：当前 TS `resolveApplySeccompPrefix` 的 argv0 分支按原路径执行，不做存在性检查；已在容器单独实测 missing + argv0 为 rc127。本轮用户明确要求 multicall 与普通路径相同规则，因此 Rust 缺失 multicall 也回退内置入口。这里不是逐字节 TS 等价，保留 DIFF，未修改 TS 或掩盖结果。若未来要求严格跟随 TS，需要调用方在“缺失 multicall rc127”与“统一内置回退”间裁决；当前两边均不会无过滤执行目标。

默认或 `seccomp:{}` 始终使用内置 helper；没有外部 override 时不会误走“无 helper”路径。`allowAllUnixSockets=true` 是显式 opt-out，仍跳过 helper。保留原有无 helper 的警告代码，但单二进制构建没有“未配置且没有 vendored helper”的正常场景；current_exe 解析/可执行性异常明确失败，不新增宽松降级。

## 两平台检查与测试计数

实际命令（未设置单线程）：

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p srt --release --locked
```

| 平台 | fmt | clippy -D warnings | 默认并行 workspace tests | locked release |
|---|---|---|---|---|
| macOS aarch64 本机 | exit 0 | exit 0 | 65 个唯一顶层测试，0 failed / 0 ignored | exit 0 |
| Linux aarch64 privileged `srt-v5b` | exit 0 | exit 0 | 73 个唯一顶层测试，0 failed / 0 ignored | exit 0 |

计数不重复累计 TLS 测试递归子进程输出。Linux seccomp 集成测试为 5/5（含新增的 8 场景参数矩阵）。macOS release 有既有 rust-objcopy 缺失 libLLVM.dylib 的 strip warning，不影响构建成功；clippy 无 warning。

Linux 使用容器 `/work` 副本；宿主仓库挂载 `/src:ro`。仅同步本轮实现与脚本到副本，复用已有真实 vendor C oracle（不重写 TS/C 源码）。容器命令：

```sh
docker exec srt-v5b bash -c 'export PATH=/usr/local/cargo/bin:$PATH; cd /work && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo build -p srt --release --locked && python3 xtask/phase5b/e2e.py'
```

Rust 检查全部成功，最后 e2e exit 1。结果从 `/work/phase5b-results.json` 导出到 `testdata/phase5b-results.json`。`xtask/phase5b/run.sh` 保留原容器全套重现入口，本轮实际复跑其相关 e2e 脚本，未改 `/tmp/srt-verify-phase5b`。

## 容器核心过滤回归

| 验收项 | 实测 TS / Rust |
|---|---|
| AF_UNIX / AF_VSOCK | 均 EPERM；AF_INET/AF_INET6、socketpair 允许 |
| io_uring | setup / enter / register 均 EPERM |
| namespace | unshare/clone NEWUSER、NEWNS、EMPTY_MNTNS、setns 与 mount API 拒绝；clone3 ENOSYS |
| allowAll | AF_UNIX OK，filters=0 |
| nested | 显式 true 可 unshare -U，AF_UNIX 仍 EPERM，filters=1；false 拒绝 |
| 线程 | pthread 16 线程 THREADS-OK |
| 清理 | Rust 正常/TERM/INT，带/不带 helper 共 6 项，无自己的 bwrap/socat/helper/marker 后代残留 |

另外文件效果、exit 37、TERM=143、KILL=137、环境移除、BASH_ENV 防覆盖、HTTP/SOCKS 代理与拒绝回归通过。清理 6 项仅 Rust 断言，不冒充 TS 精确差分。

## e2e 计数与残留项

- 全部 92：**86 PASS / 6 DIFF**。
- 79 项真实 TS CLI/C 对照 PASS；7 项无 TS 对照 PASS（observer 显式拒绝 1、Rust 清理 6）。
- 6 DIFF：4 项默认 proc 隔离断言失败、1 项 seccomp 故障文案、1 项 missing multicall 行为差异。
- 四类外部 helper 的普通/multicall 共 8 项安全断言全部 valid=true；其中 missing multicall 因真实行为不同仍记 DIFF。
- 故障注入 unshare/mount/dumpable/ambient 已由 DIFF 变为 PASS；均 rc1、stdout 空、目标未执行。seccomp 故障也是 rc1、目标未执行，保留文案 DIFF。

### P3：seccomp 安装失败诊断

Rust 为 `prctl(PR_SET_SECCOMP): Permission denied` 加 `parent setup failed: failed to fill whole buffer`；C 为 `prctl(PR_SET_SECCOMP, stub)` 和 `prctl(PR_SET_SECCOMP, namespaces)`。errno 后缀已对齐。剩余诊断反映 Rust 父子就绪握手：父 stub 设置失败时阻止子进程执行目标。为逐字节文案匹配而改握手不属于低成本修改，因此本轮保留并登记，不更改安全语义。

### 默认 /proc：环境限制、双方一致

本轮不改变语义。该 privileged 容器默认 bwrap `--proc /proc` 拓扑中，TS/C 和 Rust 都保留外层 bwrap/socat 可见性，4 项 proc/ps 断言失败但 code/stdout/stderr/tree 一致。独立验证已通过 syscall 探针确认 fresh proc mount 返回 **EPERM**；C 明确定义 EPERM 可继续，Rust 保持相同条件。

`enableWeakerNestedSandbox=true` 使用不同 bwrap proc 拓扑，双方 fresh proc 挂载成功，实际仅见 inner PID1 + worker；本轮 weaker 两组 proc 断言仍 PASS。此项记录为**环境限制、双方一致**，不把它冒充 Rust P2 回归，也不将“自身 PID=2”冒充 proc 已隔离。仍不能宣称默认完整 proc 隔离。

## 其它未扩展范围

- USER_NOTIF / SRT_OBSERVE_SOCK 仍显式拒绝，不冒充 TS 已有 observer 支持。
- 本轮只验证 aarch64 macOS/Linux；x86_64、ia32、musl 运行时未验证，先前独立验证的交叉编译记录不等于本轮运行结果。
- 未复跑整个 Phase 5a 文件系统矩阵、Yama=0 ptrace 矩阵或穷尽全部 syscall 故障。
- 测试修正记录：首轮新增文件标记断言漏配 allowWrite，已依据实际只读错误补齐；最终 JSON 是修正后整套运行结果。Linux 编译还暴露 nix 0.26 使用 from_i32 而非 from_raw，已按实际依赖 API 修正，最终检查通过。
