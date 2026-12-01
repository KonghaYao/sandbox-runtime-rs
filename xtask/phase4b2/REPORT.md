# Phase 4b2 缺陷修复与复跑报告

## 结论

**COMPLETE（本次指定修复范围）**。必修 1–6 已实现并执行测试；原 37 例差分全部 PASS。扩展 harness 为 **47 PASS / 0 DIFF**，其中 46 项 TS/Rust 比较，1 项明确标注为 Rust 256MiB 资源断言，不宣称该压力形态与 TS 完全相同。

仅修改/新增 `crates/`、`xtask/`、`testdata/` 内文件；未修改 TS、根 Cargo.toml/Cargo.lock、`.peri/plans/` 或 `/tmp/srt-verify-phase4b2/` 脚本，未执行 git add/commit/config。

## 逐项对照

| 项目 | 修复与实际证据 |
|---|---|
| 1. 启动错误 | 端口占用 exit 2 + `listen EADDRINUSE: address already in use <host>:<port>`；坏 listen fd exit 2 + `listen EINVAL: invalid argument ::`；坏 hello exit 2 + `decider unavailable: bad hello`。Rust CLI 集成测试及差分通过。独立 extras 的四种坏 hello、cli 的坏 fd 均 PASS。 |
| 2. plaintext + cred | flag 关闭仍拒绝凭据及非空 setHeaders，flag 开启允许 decider 凭据。两种 cred 场景及原 setHeaders 场景均 PASS，允许请求的上游 Bearer 内存断言通过，stderr 不含凭据。 |
| 3. TLS 时限 | ClientHello 后 10 秒内必须完成首请求头；响应完成后空闲 6 秒关闭；活动期间任一方向客户端/上游 I/O 进展重置 300 秒无进展截止时间，超时取消服务 future 并释放隧道。真实 TLS 11 秒/7 秒检查、原 10 秒握手检查通过；6/10/300 秒边界及进展重置以 Tokio 虚拟时钟测试。未额外等待真实 300 秒。 |
| 4. 256MiB | 单代理实例跨连接共享原子预算，覆盖 64MiB need_body 预留、原始 framing 回放、base64/decider 队列、连接固定缓冲及请求头/解析副本预留。分配前计数，RAII 在失败、取消、消费、队列关闭时归还。回放消费完即释放 Vec 和预算，避免 keep-alive 残留。预算不足 503 `decider_unavailable`，正文包含 `too many request bodies held for inspection`。真实慢上游压力在 5 个已 allow 的 32MiB 回放积累后拒绝后续请求；macOS RSS 峰值 300646400 bytes（约 286.7MiB），正常退出。 |
| 5. debug | `srt proxy` 和 argv0 两入口支持 `-d/--debug`，至少输出 `[SandboxDebug] [proxy-only] shutting down: lifeline closed`；默认无 debug 输出。Rust 集成测试覆盖两入口 × 关闭/短/长 flag；差分以 TS 独立入口为事件 oracle。 |
| 6. harness | invalid-0..4 比较请求帧、HTTP、exit 和 stopped 文案，不再无条件 PASS；bind-failed 严格断言 2 及原文；Origin 每连接线程处理，不因 TS 首次 TLS 探测失败停止 accept；大帧读取改为线性 bytearray；新增 cred、坏 fd/hello、debug、TLS idle、慢 body 写回、预算压力。Linux 不再使用 known-diff 豁免。 |
| 7. Connection | proxy-only TLS 上游改为 `Connection: keep-alive`，差分及独立 creds 上游断言通过。未为此引入连接池或改动 mux 模式。 |
| 8. 孤立代理对 | 错误文案对齐 `lone surrogate in frame`；invalid-3 与独立 violation/lone-surrogate PASS。 |
| 9. loopback | 保持行为；文档声称解析后丢弃 loopback，TS/Rust 实际允许显式 allow 的 loopback/localhost，登记为共同文档偏差。 |
| 10. 慢 body 写回 | 新增 `slow-body-frame`：32MiB 正文产生约 44.7MB 帧，只读帧长后停读 6 秒，两端均 503 `decider timed out`。保持 5 秒判决计时不暂停，不改为等待 flush 后计时。 |

256MiB 是应用缓冲预算，不是进程 RSS 硬上限；TLS 库、分配器与内核缓冲仍有开销。压力 harness 的 768MiB RSS 安全阈值独立于 256MiB 计数上限，测试同时要求实际出现预算 503，不以 RSS 单独判定成功。Rust 单元测试另覆盖恰好 256MiB、超出 1 byte、32 个并发拒绝请求、阻塞队列与释放后的可重用预算。

## 变更文件

- `crates/srt/src/cli/parse.rs`、`proxy_args.rs`：保留根 debug 选项并传给 proxy-only。
- `crates/srt/tests/proxy_only.rs`：真实继承 fd 的启动错误及双入口 debug 回归。
- `crates/srt-proxy/src/only.rs`：启动失败与正常停止分流、错误码/原文、debug 生命周期事件。
- `crates/srt-proxy/src/budget.rs`（新增）：256MiB 共享计数及 RAII。
- `crates/srt-proxy/src/decider.rs`：共享预算、单缓冲 base64 帧、队列释放、hello 通道错误传播、代理对文案与压力单测。
- `crates/srt-proxy/src/http.rs`：明文 flag 条件、TLS 上游 Connection、首请求/响应后/进展接线、请求头及回放预算。
- `crates/srt-proxy/src/tunnel.rs`（新增）：截止时间状态与双向进展包装器。
- `crates/srt-proxy/src/http_tests.rs`：并发预算 503、回放消费即释放测试。
- `crates/srt-proxy/src/lib.rs`、`crates/srt-proxy/Cargo.toml`：模块接线及仅测试用 Tokio test-util feature，无新增 package/lock 改动。
- `xtask/phase4b2/diff.py`、`linux.sh`：诚实比较及扩展场景。
- `xtask/phase4b2/pressure.py`（新增）：真实慢上游、allow 后回放积累、预算拒绝与 RSS 检查。
- `xtask/phase4b2/verify_readonly.py`（新增）：只读加载独立脚本，把其结果及 argv0 二进制重定向到 testdata，禁止写 pycache。
- `xtask/phase4b2/REPORT.md`、`testdata/phase4b2/diff-results.json`、`testdata/phase4b2/verification-summary.json`、`testdata/phase4b2/independent/*.json`：本次报告与原始证据。

## 双平台实际检查

环境：macOS arm64、Rust 1.98.1、Bun；Linux aarch64 privileged 容器镜像 `srt-linux-oracle`，源树只读挂载、在容器副本构建。

| 命令 | macOS | Linux |
|---|---|---|
| `cargo fmt --check` | PASS | PASS |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS | PASS |
| `cargo test --workspace --locked`（默认并行） | 80 passed / 0 failed，含 2 次自派生执行；顶层 78 | 88 passed / 0 failed，含 2 次自派生执行；顶层 86 |
| `cargo build -p srt --release --locked` | PASS | PASS |
| `SRT_BIN=... python3 xtask/phase4b2/diff.py` | 47 PASS / 0 DIFF | 47 PASS / 0 DIFF |

macOS release 仍有宿主 `rust-objcopy` 找不到 libLLVM.dylib 的 strip 告警；命令退出 0，产物用于全部 release 差分。Linux 无相应构建错误。计数明确区分自派生测试，避免重复算作独立测试。

复现：

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build -p srt --release --locked
SRT_BIN="$PWD/target/release/srt" PYTHONDONTWRITEBYTECODE=1 python3 xtask/phase4b2/diff.py
sh xtask/phase4b2/linux.sh
PYTHONDONTWRITEBYTECODE=1 python3 xtask/phase4b2/verify_readonly.py cli proto creds headers violations extras tls_limits body
```

## 只读独立脚本复跑及剩余标签

8 个 suite 共 **89 项：原始标签 77 PASS / 12 FAIL**。runner 退出 0 仅表示脚本执行完成，不表示原始断言全通过；未修改或重写其 FAIL 标签。结果在 `testdata/phase4b2/independent/`。关键修复证据：plaintext-enabled-cred、坏 fd、四种 bad hello、6s/10s TLS idle、13 项协议 fail-closed、7 项正文边界/64MiB 均 PASS。

以下保留标签不影响修复后原 37 项（37 PASS / 0 DIFF），也不隐去独立脚本的差异：

| 原始 FAIL | 判定 |
|---|---|
| cli/invalid-fd | `abc` 的 NaN 文案 vs Rust 参数文案；均 exit 2。独立原报告 H-6 已接受。不是本次 `--listen-fd 99`，后者 PASS。 |
| cli/bind-failed | 两端均 exit 2、EADDRINUSE 原文，仅每次随机端口不同，独立脚本未归一化。修复后的仓库 harness 归一化端口后 PASS。 |
| tls-allow、tls-allow-nocred、tls-allow-credonly、tls-ca-pipe（4项） | 请求帧、HTTP 和实际上游请求一致；仅 TS/Bun 首次中断的 TLS 探测使 accepted=2、errors 有 SSLEOFError，Rust accepted=1、无错误。原报告 H-2/H-8 已登记；独立 creds 的行为断言 PASS。 |
| header/host-8193 | 两端完全相同，均先 421 misdirected；脚本错误预期 400。原报告遗留风险 5 已登记。 |
| header/non-ascii-host、header/head-over-2MiB（2项） | 均 400 + bad_request 且无上游；响应正文/Content-Type 形态不同。原报告 H-9 已接受，未扩大本次修改范围。 |
| rss/format | 比较了 TS/Rust 实际 RSS 数值；格式、正值、退出码检查无失败。进程占用本不应逐值相同。 |
| debug/lines | TS 根 CLI 吞掉 -d，Rust 按本次明确要求输出事件。独立 argv0 oracle 与 Rust 双入口回归通过；不修改 TS。 |
| tls/tunnel-cap-256 | 均第 257 条隧道 503 too_many_tunnels；Rust 缺 Connection: close。原报告 H-10 已接受。 |

另：独立 cli/listen-any-interface 的原脚本把双方相同异常也写成 PASS，不能作该项有效证据；保留原始结果但不借此声称覆盖提升。

## 安全回归与验证边界

- decider 未 allow 不拨上游：deny、bodyless、plaintext 默认、TRACE、host 拒绝等场景继续断言 origin 未收到请求。
- 非法帧/断链 fail-closed：13 项独立 violations PASS，pending 503，启动后协议错误保持正常停止语义。
- stderr 不含正文/凭据：独立协议/凭据检查及新增 debug/压力检查通过；debug 仅输出停止原因，不新增请求内容日志。
- 未点名 fd：独立 pipe `KEEP` 未被消费；version 分支不触碰无效 CA/listen fd。
- 无界正文回放/队列：共享预算边界、并发拒绝、取消归还与真实慢 origin 压力通过；没有通过放宽 64MiB 或队列上限规避限制。
- 真实 300 秒 TLS 无进展端到端等待未执行；已有虚拟时钟边界测试及客户端/上游读写进展接线。未宣称完整所有慢客户端/分配器组合的 RSS 证明。
