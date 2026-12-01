# Phase 5a 已确认缺陷修复报告

结论：**PARTIAL**。P1 已修复；依赖文案、默认警告静默、未实现配置文案已修复。SIGINT 依照任务允许的安全例外保留及时终止，并已双跑 Node/Bun、登记差异。deny glob 和复杂路径边界继续 fail-closed。默认并行 workspace 测试存在原报告已记录的 proxy protocol 不稳定，不能宣称全验收通过。

只修改 `crates/`、`xtask/`、`testdata/`；没有修改 TS、根 manifest/lock、`.peri/` 或 `/tmp` 验证脚本。没有执行 git add/commit/config。git 初始化仅发生在容器测试 fixture，未添加、提交或修改 git config。

## 修改文件

- `crates/srt-platform/src/linux/mounts.rs`：现存 write-deny 文件 self ro-bind；缺失文件使用普通空文件；仍保留 read mask，避免 denyWrite 重新暴露 denyRead；占位源目录只读绑定以防 `/tmp` 可写时被改写。
- `crates/srt-platform/src/linux/temp.rs`：独立持有普通空文件源，当前 uid、0666、私有目录；退出或权限设置失败时清理；增加文件类型/内容/权限/属主/清理单测。
- `crates/srt-platform/src/linux/dependencies.rs`：`Error: Sandbox dependencies not available: ...`，多个错误按 TS 用逗号拼接。
- `crates/srt/src/manager/backend.rs`：警告仅 debug 输出；不支持的配置键完整收集、排序，不再只报告首个键。
- `crates/srt/src/manager/run.rs`：向 backend 传递 CLI debug；unsupported 不再使用配置加载失败的默认回退提示，拒绝行为不变。
- `crates/srt-platform/src/linux/spawn.rs`：只增加现有信号策略的安全解释，未改变其运行行为。
- `crates/srt/tests/{cli_golden,cli_regressions,macos_execution}.rs`：更新相关文案/默认静默断言。
- `crates/srt/tests/unsupported_config.rs`：跨平台精确验证多个键的确定性排序、无 stdout、exit 1、无误导性 fallback。
- `xtask/phase5a/e2e.py`：比较 code/stdout/stderr/文件树；新增 mandatory 读取、真实 git status、普通占位、deny glob、read symlink、Node/Bun/Rust SIGINT 和清理断言。文件树包含类型、权限、uid/gid、内容摘要、symlink 目标；只忽略测试驱动自身的 settings.json。oracle 编译缓存/npm 日志移到 fixture 外，不过滤 HOME。临时根路径归一化为 `$ROOT`，不归一化真实错误差异。
- `xtask/phase5a/REPORT.md`：更正此前“/dev/null 读取为空”的错误结论；本文件记录最新裁决。
- `testdata/phase5a-fix-*`：本轮原始结果与测试日志；旧 `phase5a-*` 为历史证据，未冒充本轮结果。

## 逐项结果

| 项 | Rust | TS | 裁决 |
| --- | --- | --- | --- |
| 现存 denyWrite 文件读取 | 原内容，exit 0 | 原内容，exit 0 | P1 PASS |
| 默认 mandatory `.git/config`、`.bashrc` | 普通文件，可读 | 可读 | P1 PASS |
| allowWrite 真实仓库 `git status --porcelain` | exit 0 | exit 0 | P1 PASS |
| `.git/config`、`.git/hooks`、`.bashrc`、denyWrite 写入 | 拒绝，原文件树不变 | 拒绝，原文件树不变 | PASS |
| 缺失 denyWrite 文件 | 普通空文件，0666/current uid，可读不可写，退出删除 | nodev 字符设备，不可读 | 按任务要求修复；写错误 EROFS/EACCES 差异登记 |
| bwrap/socat/rg 缺失、显式不可执行路径 | 精确前缀、exit 1、不启动子命令 | 同 | PASS |
| 旧 bwrap 默认警告 | 静默；`--debug`/`SRT_DEBUG` 才输出 | 默认静默 | PASS；Phase 5b 内置 seccomp helper 后不再有 `seccomp not available` 警告 |
| `seccomp:{}` | exit 0、命令执行、AF_UNIX EPERM | 忽略并运行 | Phase 5b 起支持；e2e 断言语义过滤实际生效 |
| `decider:{}` | 确定性列出键、exit 1 | 忽略并运行 | 保留明确拒绝，不宣称与 TS 运行行为相同 |
| `sleep 3`，向 CLI 发 SIGINT | 约 2 ms 退出 0，无 DONE，清理通过 | Node/Bun 约 3 秒后 DONE、exit 0 | 保留安全例外 |
| denyRead/denyWrite glob | 启动前拒绝，无子命令、文件树不变 | 运行期展开；denyWrite 新建文件本身有漏洞 | fail-closed，未实现 |
| writable symlink deny/nameLocation | 启动前拒绝 | 运行后 EROFS 或悬空链接 | fail-closed，未实现 |

未实现配置示例（Phase 5b 前）：

```
Error: Unsupported configuration keys in this build: decider, network.decider, seccomp. Refusing to run without the requested configuration.
```

Phase 5b 合入 seccomp 后，`seccomp` 已支持，不再列入拒绝键；当前只拒绝 `decider`：

```
Error: Unsupported configuration keys in this build: decider. Refusing to run without the requested configuration.
```

TS 的 schema 会忽略这些键，Rust 不应声称“回退默认配置”；这里明确说明 Rust 的拒绝边界，不声称 TS 支持这些安全能力。

## SIGINT 安全裁决

TS `src/cli.ts` 对 `child.kill('SIGINT')` 的实现只给包装 child 发信号。容器中 Node 24.22.3（`tsc` 编译的 `dist/cli.js`）和 Bun 1.4.2（`src/cli.ts`）均实际输出 `READY\nDONE\n`，耗时约 3 秒。

Rust 继续对独立进程组调用 killpg，并保留 2 秒 SIGKILL watchdog。这避免仅中断包装进程后，仍有后代继续执行用户命令、持有代理或挂载资源。正常中断、SIGTERM、启动失败清理均覆盖；不保证 SIGKILL 后 Rust 析构，也未穷尽启动前信号窗口。该选择是任务允许的安全例外，不是 TS 等价修复。harness 明确保留一个 SIGINT DIFF，而不改 oracle 或消除 DONE 差异。Node/Bun 的 contract 只证明命令完成，不把它们额外留下的资源算作 Rust 回归。

## 实际验证

环境：`docker run --rm --privileged -v <repo>:/src:ro srt-linux-oracle`，本轮命名容器 `srt-5a-fix`，复制到 `/work/src` 构建运行。`/tmp/srt-verify-phase5a` 只读挂入后，在容器内复制成可写结果目录；脚本原文不变，fs_matrix/cleanup/deps/nodev/sig3 的 SHA256 与宿主逐一相同。没有运行含 git add/commit/config 的 gitcheck/gitallow 脚本，改由不含这些命令的 harness 真仓库用例覆盖。

| 检查 | 结果 |
| --- | --- |
| Linux `cargo build -p srt --release --locked` | PASS |
| Linux `cargo fmt --all --check` | PASS |
| Linux `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| Linux `cargo test --workspace -- --test-threads=1` | 65 个唯一顶层测试 PASS；不重复计算 TLS 子进程输出 |
| Linux 默认 `cargo test --workspace` | 曾通过；本轮最后并行重跑在 `http_trailer_and_raw_byte_order` 失败；另一次同 suite 的 `malformed_upstream_is_502` 也失败；原报告已有相同不稳定观察，本轮未修改 proxy |
| macOS `cargo build -p srt --release --locked` | PASS；既有 rust-objcopy 缺 libLLVM.dylib 的 strip warning，exit 0 |
| macOS fmt/clippy、完整 `cargo test --workspace` | PASS；63 个唯一顶层测试（含 macos_execution 2） |
| 增强实现方 harness | 76 case：67 PASS / 9 登记 DIFF，exit 1，不冒充通过 |
| 独立 `fs_matrix.py` | 50 case：45 code/stdout/tree 相同、44 stderr 相同；原为 44/0；case 07 denyWrite 读取由 DIFF 变 SAME |
| 独立 `nodev.py` | `.git/config`、`.bashrc` 均 regular file 644；catrc=0，stderr 空 |
| 独立 `deps.py` | 缺失 bwrap/socat/rg、坏显式路径、旧版本默认静默全部对齐；uid0 缺能力前缀对齐 |
| 独立 `cleanup.py` | 5/5 PASS：正常、SIGTERM、SIGINT、mount-plan refusal、bwrap exec failure；无新增进程/临时目录/placeholder |
| 独立 `sig3.py` | TS DONE/3 秒、Rust 无 DONE/立即，均 exit 0，与安全例外相符 |
| 独立 `net5.py` | allow/deny、direct blocked、SOCKS5、外部双端口、SOCKS4、HTTPS absolute-form 无回归；凭证占位随机 UUID 差异保留，不保存其敏感配置/输出 |
| 自建代理/e2e/清理 | proxy allow/deny、SOCKS、hello、cleanup exit/SIGTERM PASS，比较 stderr 与文件树 |

默认 workspace 并行失败及串行通过均保留日志，不把串行通过表述为默认命令全绿。序列化是定位测试间干扰的检查，不是实现修复，也未改变项目测试配置。

## 9 个 harness DIFF（全部登记）

1. writable symlink write deny 启动前拒绝（P2）。
2. denyRead 与同目标 allowWrite：Rust 保持隐藏，TS 重开（P2）。
3. 缺失 deny 文件写失败：普通文件 EROFS / TS nodev EACCES（P3）。
4. denyWrite 位于 read tmpfs：空只读目录 EROFS / TS ENOENT（P3）。
5. 缺失 deny 普通文件读取：Rust 成功 / TS 字符设备失败（P3，任务要求）。
6. denyRead glob 启动前拒绝（P3）。
7. denyWrite glob 启动前拒绝；TS 仍可创建新 .tmp（P3）。
8. writable read symlink 名称启动前拒绝（P3）。
9. SIGINT 时 Rust 提前终止 / TS 等待 DONE（P3，安全例外）。

独立 fs_matrix 还保留 `denyRead:["/"]` + allowRead/allowWrite/cwd 组合的启动行为差异：TS 因只读目标创建失败，Rust 可启动且仍拒绝 mandatory 写；未为模拟 TS 启动失败而降低隔离。

## 仍未实现/未完整验证

- denyRead glob 需完整枚举、错误分类、符号链接名称/目标共同保护和运行期快照，不能仅用现存匹配替代安全边界；本轮保持 fail-closed。denyWrite glob 同理，且不能复制 TS 对未来文件的绕过缺陷。
- 复杂 symlink/nameLocation、dangling deny、unmakeable 挂载点、完整 ancestor pin/EXDEV/EBUSY/根 cover 交叉矩阵未补齐。普通/root writable rename 阻断通过不代表全覆盖。
- 长参数已有 9000/NUL/匿名 --args 和实际长 profile 测试，TS mandatory/config 参数占比长说明仍未对齐。
- seccomp/AF_UNIX 限制由 Phase 5b 提供；e2e 已断言 `seccomp:{}` 下 AF_UNIX EPERM、`allowAllUnixSockets:true` 放行。默认 debug 静默不代表未限制。SIGKILL 后清理、真正 TLS 凭证注入组合不作完成声明。

## Phase 5b 合入后的断言更新（2026-12-01）

Phase 5b 使 Phase 5a e2e 的 3 条旧断言与实际行为不符（非产品回归），已按当前实现修正：

| 旧用例 | 新断言 | 用例名 |
| --- | --- | --- |
| `unsupported seccomp` 期待 exit 1 | `seccomp:{}` exit 0、stdout 正常、AF_UNIX `EPERM` | `seccomp supported and filtering` |
| `unsupported decider,seccomp` 期待同时拒绝 | 仅拒绝 `decider`，错误消息只列 `decider`；`seccomp` 放行 | `unsupported decider, seccomp accepted` |
| `bwrap warnings debug only` 期待 `seccomp not available` | 不再出现该警告；旧 bwrap <0.5.0 警告仅在 `SRT_DEBUG` 输出 | 同名 |

`bwrap old version silent` 仍比较 Rust/TS 默认静默。修正后 `sh xtask/phase5a/run.sh` 为 76 case：67 PASS / 9 个已登记 DIFF（exit 1，不冒充通过）。本轮原始输出：`testdata/phase5a-e2e-final.log`。

经验更正：write deny 的目标是保留读取并拒绝修改；源文件类型是安全语义的一部分。以后挂载回归必须同时验证内容可读、写失败、stderr、文件树及清理，不能仅凭退出码或空 stdout 判断。
