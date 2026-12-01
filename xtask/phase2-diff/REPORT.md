# Phase 2 实现与自测报告

## 结论

已实现 macOS seatbelt 真实执行；**未宣称 TS 完全等价或独立验收通过**。最终黑盒矩阵：Bun、Node 两种 oracle 各 **75 cases，74 PASS / 1 DIFF**；另有 **8 / 8 fail-closed 安全反例 PASS**。唯一运行行为 DIFF 是任务指定的更严格网络边界（见下）。harness 遇到 DIFF 会退出 1，不会把它隐藏为 PASS。

环境：macOS 26.5.1，Bun 1.4.2，Node v26.9.0。所有运行证据均在 `/tmp`，不使用或修改真实用户的 `~/.srt-settings.json`。

## 文件与职责

- `crates/srt-platform/`：`#![forbid(unsafe_code)]`；静态基础 SBPL 白名单、网络/pty/AppleEvents/Mach 规则、读写优先级、mandatory denies、rename 防绕过、glob 名字/模式双读、读限制的原名/realpath 双拼写；直接调用 `/usr/bin/sandbox-exec -p <profile> <shell> -c <command>`。
- `crates/srt-platform/src/macos/spawn.rs`：stdin/stdout/stderr 继承，SIGINT/SIGTERM 转发、退出码映射、spawn 错误归一化；子进程结束后关闭信号迭代器并 join 转发线程。无临时 profile 文件或后台日志进程。
- `crates/srt/src/manager/backend.rs`：配置能力检查、外部代理端口硬门槛、默认写路径、shell 查找、环境变量与 PWD 准备。
- `crates/srt-core/src/config/loader.rs`：新增原始 JSON guard 入口；在 schema 剥离未知字段前拒绝 decider 等未支持能力。纯逻辑仍禁止 unsafe。
- `crates/srt/src/manager/run.rs`：用有效配置执行后端；保留 control-fd 零长度探测，但拒绝执行需要热更新的命令。
- `crates/srt/tests/macos_execution.rs`：真实 seatbelt 执行和 fail-closed 回归；更新两处 Phase 1 测试中已过期的“所有执行都不可用”预期。
- `xtask/phase2-diff/run.py`：纯 CLI 黑盒差分，独立 HOME/cwd/配置、固定夹具、文件效果和语义断言、逐例 JSON 证据。

根 `Cargo.toml` 未改。Cargo 自动将 workspace 内的 path 依赖 `srt-platform` 识别为成员，`cargo metadata` 已确认它参加 workspace 检查。根 `Cargo.lock` 的构建期自动变动在交付前撤回，以遵守仅改 `crates/`、`xtask/`、`testdata/` 的限制；下次 Cargo 命令会按 manifest 重新生成。新增依赖是平台层安全封装 `signal-hook 0.3`，信号和 fd 操作使用现有 `nix 0.26` 的安全 API；新增代码零 unsafe。

## 已执行检查

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p srt --release
python3 xtask/phase2-diff/run.py --out /tmp/srt-phase2-delivery-bun
python3 xtask/phase2-diff/run.py --node --out /tmp/srt-phase2-delivery-node
```

- fmt、clippy 通过。
- Rust **32 tests PASS，0 failed，0 ignored**：3 CLI/manager 单测 + 3 CLI golden/home/fail-closed + 3 CLI regressions + 2 macOS 集成 + 16 core 单测 + 2 config vectors + 1 rule vectors + 2 platform 单测。golden 测试内部仍逐条检查原有语料，32 是 Rust test 函数数，不是向量数。
- release 构建退出 0。环境残留警告：工具链 `rust-objcopy` 缺少 `libLLVM.dylib`，strip 失败；未跳过构建、未改工具链配置。
- `target/release/srt -s /tmp/srt-phase2-node-final/hello/fixture/settings.json -c 'echo hello'` → stdout `hello\n`，exit 0。
- 越界写入：两侧 exit 1，stderr 均为 `/bin/bash: ../outside/new: Operation not permitted\n`，文件没有创建。相同目录权限下允许区可写；非 localhost `connect_ex` 返回 EPERM（1），证明不是裸奔执行。
- 额外发现并修复宿主 fd 继承差异：原 Rust 可读 `pass_fds` 传入的宿主文件，TS 不可读。修复后 fd 3 及以上设置 CLOEXEC，双方 `cat <&3` 都 exit 1、`Bad file descriptor`、无宿主文件输出。正式矩阵已加入此项。

## 差分矩阵与证据

完整最终结果：

- `/tmp/srt-phase2-delivery-bun/report.json`：75 / 74 PASS / 1 DIFF，安全 8 / 8。
- `/tmp/srt-phase2-delivery-node/report.json`：75 / 74 PASS / 1 DIFF，安全 8 / 8。
- 各 case 的 `result.json` 保存输入配置、命令、TS/Rust exit/stdout/stderr、文件树；`fixture/settings.json` 可供复现。

`--node` 先 `bun build --target=node --format=cjs` 到 `/tmp`，再用 Node 执行生产入口；直接 Node 读取 TS 的 `.js` import 不能工作。Bun 模式直接运行 `bun src/cli.ts`。Bun 转译缓存显式放在报告目录，而非临时 HOME，避免 oracle 宿主缓存污染文件树比较。运行中的端口由 harness 持有的监听 socket 分配，其他 case 使用端口 9。

覆盖：读写 allow/deny、嵌套 deny 优先级、读根 `/`、文件/目录重开、glob deny、rename/祖先移动防绕过；mandatory 文件/目录与 allowGitConfig、深度 1/3/10；symlink 写逃逸与读绕过；真实 `[WIP] project` 的 spelled/literal/pattern；默认设备和 `/tmp/claude`；两种便利目录 denyRead 剔除/重开；filesystem.disabled；22 个环境变量逐字；exit 7、INT/TERM/KILL、缺失命令、缺失 shell、外部信号转发、stdin、argv quote、宿主 fd；代理端口可连、非代理回环拒绝、非 localhost 出站拒绝；pty/Mach/AppleEvents/weakerNetwork/Unix sockets 的 profile 编译及基础执行。

pty/Mach/AppleEvents/Unix socket opt-in case 仅证明对应 profile 可编译并执行，不证明所有 IPC/应用交互均已独立验证。没有伪造这些能力的端到端覆盖。

### 唯一 DIFF：allowLocalBinding 的非代理 localhost 出站

输入：两端口同为 harness 代理端口 P；`network.allowLocalBinding: true`；另起 `127.0.0.1:Q` 监听且 Q != P。命令：

```python
import socket
s = socket.socket()
r = s.connect_ex(('127.0.0.1', Q))
print(r)
raise SystemExit(0 if r == 0 else 1)
```

| 项目 | TS | Rust |
|---|---|---|
| exit | 0 | 1 |
| stdout | `0\n` | `1\n`（EPERM） |
| stderr | 空 | 空 |
| 文件效果 | 无变化 | 无变化 |

最小复现可运行完整 harness，查看 `network-localbinding-other-local/result.json`。TS 在 allowLocalBinding 时发出 `(allow network-outbound (remote ip "localhost:*"))`；任务第 4 条明确要求只允许代理端口，因此 Rust **不发出此宽允许**，只开放 bind/inbound，不放开 localhost 全端口出站。保持 DIFF 计数，等待调用方/独立 verifier 裁决，不将更严格行为冒充等价。

## fail-closed 边界

8 项实测：缺两个端口、仅一个端口、credentials 非空、tlsTerminate、mitmProxy、parentProxy、network.decider、seccomp。均 exit 1、stdout 空、确定性 `not supported in this build`、无 marker 文件。缺端口错误：

```text
Error: local proxy is not supported in this build; both network.httpProxyPort and network.socksProxyPort must be explicitly configured for external proxies
```

此外拒绝 network 中未实现的请求过滤/隧道/头处理字段，拒绝 `javaAgentJarPath`、非空 `git.safeDirectories`、其他后端显式参数、未知根/network/filesystem 字段。`credentials: {}` 可接受；有字段即拒绝（包括空 files/envVars 数组），不会静默忽略凭证请求。

外部代理模式不提供域名、解析地址、请求过滤的本地实现；这些标准网络策略字段与 TS 外部代理模式一样依赖调用方维护的代理。seatbelt 在本机构成的安全边界是端口级隔离，而不是外部代理内部策略。

## 未实现项与已知限制

1. **违规监控/store/注解未实现。** TS `initialize` 的第三参数 `enableLogMonitor` 默认 false（manager:1173），CLI 只传 runtimeConfig（cli:515）；因此双方 CLI 都不启动 `log stream`、不自动输出 `<sandbox_violations>`。Rust 未提供开启此能力的入口，SBPL 也未编码命令日志归因。不能声称已完成库级监控。
2. **control-fd 热更新未实现。** 参数解析/探测保留；有可用 fd 且要求执行时明确拒绝，不消费策略数据，防止忽略收紧规则。
3. **本地 HTTP/SOCKS/mux、MITM、凭证处理、Java agent、Linux/Windows 未实现。** 相关显式配置拒绝，不降级到无沙箱。
4. **git.safeDirectories 非空暂不支持**，确定性拒绝；allowGitConfig 已实现。
5. **大 profile 未做 TS 的 literal-deny 分组压缩**；参数过大或 SBPL 编译失败保持硬错误，不删规则重试。
6. Phase 1 的 lone surrogate、过深 JSON、超范围数字依然拒绝，错误文案/接受性不完全等价；未为这些输入引入宽松解析。
7. Debug 完整初始化日志未逐字复制；本矩阵清空 SRT_DEBUG。缺失 shell 已比较；固定系统 `/usr/bin/sandbox-exec` 的真实 spawn 失败未通过破坏系统文件来强制注入，仅实现了错误映射分支。不存在的用户命令属于 shell 的 exit 127，不冒称 spawn 失败。
8. 信号转发覆盖子进程执行期；未补齐 TS 在长 initialize/wrap 阶段的全部 AbortController 语义。fd CLOEXEC 在单次 CLI 中准备，无外部库并发 spawn API；未声称线程安全通用进程库。
9. symlink/glob 已覆盖列出的常见场景，不代表穷尽所有路径竞争、Unicode、超长 glob 或文件系统变更组合。所有额外拒绝/编译失败应继续 fail-closed。

未修改 TS、package.json、真实用户配置；未运行 git add/commit/config；没有创建独立 verifier 或替代独立验证阶段。
