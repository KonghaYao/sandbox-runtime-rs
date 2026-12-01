# Phase 5a Linux bwrap：部分实现交付

> 历史报告：本轮已确认缺陷修复与最新验证以 `FIX-REPORT.md` 为准；下述测试计数、警告和信号覆盖为修复前记录。

## 结论

基础 Linux bwrap 后端已可运行，但 **Phase 5a 未完整验收通过**。复杂路径边界仍有明确的 fail-closed 拒绝；不得把本报告当成全量 TS 等价或发布批准。

只修改/新增 `crates/`、`xtask/`、`testdata/`；未修改 TS、根 Cargo manifest/lock、`.peri/plans/STATUS.md`。未执行 git add/commit/config。此文件代替受修改范围限制而不能更新的 STATUS。

## 实现

- `crates/srt-platform/src/linux/dependencies.rs`：bwrap/socat 显式可执行路径、PATH 查找、rg 检查、bounding + inheritable capability union、uid0 无 CAP_SETFCAP 时实际 bwrap 探测、旧版本警告、seccomp 缺失警告。
- `linux/mounts.rs`：只读根、allowWrite、denyRead tmpfs/文件 mask、allowRead carve-out、denyWrite 后置效果、最终目标去重、路径解析缓存、默认写路径、mandatory ripgrep 扫描（默认深度 3）、普通祖先 pin、根 writable 的 cover、缺失 deny 的首个缺失组件 placeholder、活跃计数和延迟清理。
- `linux/mod.rs`：bwrap 参数顺序、env、unshare-net/pid/user、cap-drop ALL、/dev、/proc、清除 SRT_ALLOW_NESTED_USERNS、可用时 disable-userns。
- `linux/bridge.rs`：宿主 unix→TCP socat、mux 同端口复用、不同外部端口双桥；内部 3128/1080 dual-stack listener + IPv4 fallback，纯 shell sockstat/uptime 就绪轮询，EXIT trap。
- `linux/spawn.rs`：SIGINT/SIGTERM 转发和超时 kill；9000 参数/NUL/命令过长检查，O_TMPFILE + fd9 的 --args 路径。
- `linux/reaper.rs`：CLI 启动桥前设置 subreaper，回收自己的孤儿后代，避免不回收子进程的 Docker PID1 积累 zombie。唯一局部 unsafe 是带 SAFETY 说明的整数 prctl 调用；macOS 保持 forbid(unsafe_code)。
- `linux/probe.rs`：probe/rg 同时排空 stdout/stderr，5 秒 probe / 10 秒 rg 超时，回收进程组。
- `linux/temp.rs`：0700 随机临时目录，无额外依赖，无 Cargo.lock 变化。
- `crates/srt/src/manager/{backend,run}.rs`：Linux cfg dispatch；复用 Phase 3/4 代理、凭证 env、CA 保护、control-fd，内部代理端口 3128/1080，保留外部双端口。
- `crates/srt/tests/cli_regressions.rs`：Linux 已支持执行后，control-fd 回归不再断言“平台不支持”。

## 验证

Linux：`srt-linux-oracle`，`--privileged`，宿主仓库 `:ro`，在 `/work/src` 副本构建。镜像默认 PATH 含 cargo，但 `bash -lc` 重置 PATH；本次使用 `bash -c`。初次安装了缺失的 rustfmt/clippy，工具链由仓库配置选到 1.98.1。

| 检查 | 结果 |
| --- | --- |
| cargo fmt --check | PASS |
| cargo clippy --workspace --all-targets -- -D warnings | PASS |
| cargo test --workspace | 63 个顶层 test PASS；TLS 测试内部额外起子进程的输出不重复计数 |
| cargo build -p srt --release --locked | PASS，使用宿主原始 Cargo.lock |
| macOS cargo build -p srt --release --locked | PASS；本机 rust-objcopy 缺 libLLVM.dylib 的 strip 警告，构建 exit 0 |
| macOS cargo test -p srt --test macos_execution | 2 PASS |
| Linux e2e/TS 差分 | 58 case：56 PASS / 2 DIFF |
| 文件系统矩阵 | 42 case：40 PASS / 2 DIFF；包含 hello/退出码边界 |
| 正常退出/SIGTERM 清理 | 2 PASS；无新增 bwrap/socat（包含 zombie）、socket/临时目录、placeholder |
| 长 mount profile | 单元测试实际启动 bwrap，从匿名文件读取 650 个 --dir，PASS |

中途一轮 workspace tests 的 `srt-proxy/tests/protocol.rs` 出现两个失败（原始头顺序、malformed upstream）；没有修改 proxy 实现，后续完整 workspace 重跑通过。根因未定位，作为既有测试稳定性观察，不把中间失败隐去。

TS oracle **在 Linux 容器内实际运行 Bun 1.4.2 + src/cli.ts**。比较退出码/stdout 与语义断言；依赖检查对 Rust 做精确错误片段断言。不是 Node 生产 oracle 的全量逐字 stderr 对照。通过 bwrap wrapper 另外捕获 mount 参数和 env 名称；不捕获 env 值/认证 token。argv 检查只断言列出的关键 mount 语义，不声称逐词或全序相等。

原始用例结果：`testdata/phase5a-e2e.json`。最终构建/测试记录：`testdata/phase5a-checks.log`。复跑：`sh xtask/phase5a/run.sh`；harness 有 DIFF 时返回 1，不冒充通过。

## 两个 DIFF（均有最小复现）

### P2：writable 名称中的 symlink deny 提前拒绝

准备 `write/blocked` 文件，`write/deny-link -> blocked`。配置：

```json
{"network":{"allowedDomains":[],"deniedDomains":[]},"filesystem":{"denyRead":[],"allowWrite":["/fixture/write"],"denyWrite":["/fixture/write/blocked","/fixture/write/deny-link"]}}
```

命令：`echo STARTED; echo no > /fixture/write/deny-link`。

TS：先运行命令，再以 EROFS 拒绝写入。Rust：启动前 `Cannot safely pin symlinked write deny in Phase 5a`，exit 1，命令未运行。当前拒绝防止只 mask canonical target 而留下可替换 symlink 名称；需补齐 TS placeholder 分支才能缩小拒绝。

### P2：denyRead / allowWrite 同目标的优先级有意遵循任务要求

准备 `write/secret/hidden` 文件。配置：

```json
{"network":{"allowedDomains":[],"deniedDomains":[]},"filesystem":{"denyRead":["/fixture/write/secret"],"allowWrite":["/fixture/write/secret"],"denyWrite":[]}}
```

命令：`test ! -e /fixture/write/secret/hidden`。

Rust exit 0，隐藏内容；TS exit 1，重新 bind 的 allowWrite 暴露内容。任务明确要求 denyRead 赢，因此保留更严格结果，不改成 TS 当前行为。

## 重要的非逐字/非完整等价边界

- **已由本轮修复更正**：此前把现存 denyWrite 文件绑定到 `/dev/null`，并声称“读取为空”，判断有误；nodev 实际导致 EACCES。现存文件已改为 self ro-bind，缺失文件改为普通空文件；最新证据和残余差异见 `FIX-REPORT.md`。
- 错误枚举保留 `too_many_arguments` / `nul_in_path` / `args_file_unavailable` / `command_too_long`；部分长参数错误文案尚未补 TS 的 mandatory/config argument shares 长解释及所有动态大小/原因细节，不能宣称逐字等价。
- 普通 fs 计划按 dest 去重。`allowWrite:/` 的 TS ancestor cover 形状本身需要先 pin 再 cover，同一祖先可能产生重复 self-bind；严格“全 argv 每个 dest 只出现一次”尚未完成。
- 默认 `/tmp/claude` 按 TS 仅在宿主已存在时加入 allow bind，不自动创建。测试覆盖默认 stdio/dev、HOME 便利目录；未单独建立并验证 /tmp/claude 的存在/缺失矩阵。

## 必须补齐/后置登记

1. **Phase 5a 未完成**：deny glob 展开；credential deny glob 目前启动前明确拒绝。含 glob 字符的真实 allowWrite 目录和 literal 条目已实测。
2. **Phase 5a 未完成**：复杂 symlink/dangling deny、缺失路径后 '..'、混合 nameLocation/realOf carve-out、settled/transient errno 的完整分支；当前不确定时 fail-closed。
3. **Phase 5a 未完成**：unmakeable 挂载点的 TS “判断→占位/跳过并记录”完整实现。普通缺失 placeholder 已实现；只读父目录、v9fs/immutable、不可搜索目录目前可能拒绝启动，未做完整运行矩阵。
4. **Phase 5a 未完成**：全量祖先 pin 的 EXDEV/EBUSY、并发 shared placeholder、强制 cleanup、root cover 的复杂挂载交叉矩阵；已有普通/root writable rename 阻断用例不能证明所有组合。
5. **Phase 5a 未完成**：credential 文件 mask 当前保留 Phase 4 的 deny fallback，未新增 sentinel file bind；CA 原始证书/私钥保护保留。Linux MITM/credential 端到端组合未做专项回归。
6. **Phase 5b**：seccomp、AF_UNIX/VSOCK/io_uring、violation monitor、观察 socket、完整 enableWeakerNestedSandbox / allowNestedUserNamespaces 矩阵。
7. 清理覆盖正常退出和 SIGTERM；SIGINT 专项、启动窗口信号、SIGKILL 后宿主清理不作完成声明。SIGKILL 不会运行 Rust 析构。
8. Windows、Java agent、git.safeDirectories 仍保持既有 unsupported 边界。
