# Phase 4b1 实现与自建差分报告

## 结果与边界

- 本次确认缺陷修复：**COMPLETE**。必修 1–4 与三类诊断均已修复并实跑；保留差异见下表。
- 只读复跑独立 harness，加上补充的 wrapped-command 事件检查：**33 项断言 PASS / 0 FAIL**。逐项 TS/Rust 观测、诊断全文及脚本 SHA256 见 `testdata/phase4b1/fix-verification.json`。这不是重新独立验收或所有输入等价的声明。
- 既有自建差分的历史结果：86 cases / 86 PASS / 0 DIFF，见 `testdata/phase4b1/differential.json`；本轮没有把该历史计数当作修复证据。
- `cargo fmt --check`：exit 0。
- `cargo clippy --workspace --all-targets -- -D warnings`：exit 0。
- `cargo test --workspace`：**62 个顶层测试 PASS，0 failed，0 ignored**；TLS 测试另启动两个隔离子进程，各执行 1 test，均 PASS（合计 64 条成功 test result）。较修复前新增 4 个顶层测试，并加强既有 UTF-16/extract 断言。
- `cargo build -p srt --release --locked`：**exit 0**，产物 `target/release/srt`。先复现 exit 101，再正常执行 `cargo build -p srt --release`（exit 0）让 Cargo 更新根 lock；与独立报告的 `Cargo.lock.orig` 相比只增加 srt-proxy 的 `regress`、`ring` 直接依赖记录。没有手改或恢复旧 lock。
- 工具链 `rust-objcopy` 缺 `libLLVM.dylib`，仍有 strip warning；不影响上述构建 exit 0，未改工具链配置。
- 零新增 unsafe；没有 git add/commit/config；TS `src/`、`test/`、`package.json` 未修改。除用户第 1 项明确要求的根 `Cargo.lock` 外，编辑/新增仅限 `crates/`、`xtask/`、`testdata/`。

## 实现位置

- `crates/srt-proxy/src/credential.rs`：内存 registry、uuid4 哨兵与字节长度填充、env/file 提取、重复捕获复用、文件 maskDuplicates、JWT/claim fake、AWS pair 自动/显式注册、诊断脱敏。
- `crates/srt-proxy/src/sigv4.rs`：检测 header/streaming/presigned/SigV4A，按 host 和 fake access key 精确匹配，deny/passthrough、canonical URI/query、SHA256/HMAC-chain 重签。
- `crates/srt-proxy/src/substitution.rs`：跨 chunk 的有界流式替换、64 MiB 签名体缓冲 sink，不落盘请求体。
- `crates/srt-proxy/src/http.rs`：TLS/明文门控、header/body 注入、重签、Content-Length/chunked 处理、CONNECT 命令归属继承。
- `crates/srt-proxy/src/policy.rs`、`socks.rs`：命令元数据、100 条 tail、按命令及全局 substring ignore、注解格式、HTTP/SOCKS task-local 归属隔离。
- `crates/srt/src/manager/backend.rs`、`crates/srt-platform/src/macos/spawn.rs`：凭证启用、子进程 set/unset、独立 SBPL 凭证读拒绝集；不受 allowRead 覆盖。
- 新增测试 `crates/srt-proxy/tests/{credentials,attribution}.rs` 及 examples fixtures；原 macos unsupported 测试不再把空 credentials 当作未实现功能。
- `crates/srt/src/manager/control.rs` 无需修改：移除 backend 对 credentials 的一刀切拒绝后，原有 validate→atomic update 路径即可接受合法 credentials.sigv4；TLS 参数改变仍按 Phase 4a 边界拒绝整行。

## TS/Rust 逐项对照

| 范围 | TS oracle 行为 | Rust 与证据 |
|---|---|---|
| env mask/deny | mask 为哨兵；deny unset；不存在则跳过 | CLI 差分通过；随机哨兵只比较形状/语义，不比较随机字节 |
| injectHosts | 按每条 credential 独立门控；省略取 allowedDomains 去端口 | localhost 注入 header/body，127.0.0.1 保留哨兵；同值不同名称单测独立哨兵 |
| env extract | 全局捕获组 1；同值复用；只替换捕获位置 | CLI structured 用例、optional capture 缺失拒绝单测通过 |
| env maskDuplicates | TS env schema/helper 没有该参数；env 不进行 duplicate 扫描 | 保持同样行为；文件支持此选项 |
| file mask/deny | 成功 mask 在 macOS 降级 deny；deny 路径直接拒绝 | CLI 实际 cat EPERM；独立 protected_read 规则；mask 成功路径 literal，deny 配置保留 glob/name 双读规则 |
| extract 无匹配 | warn 明确警告且源可见；deny unset/read deny；error spawn 前 exit 1 | env/file 三策略与警告/error stderr 逐字差分通过 |
| 文件缺失/不可读/目录/非 UTF-8 | TS 跳过，仅 debug 诊断 | Rust 跳过并 stderr 警告：有意更响亮，未声称逐字等价；没有把内容带入诊断 |
| JWT claim | 原 header、修改 payload、固定 fake signature；保留非敏感 claim；全 token 与单 claim 均可注入 | 子进程 JWT、Bearer、单 claim header、非 injectHost 保留 fake 的 CLI 差分通过 |
| 非法 JWT | TS warning、原变量保持，不是 error | Rust 同样 warning/fail-open；结构性单测覆盖；详见剩余边界 |
| 明文注入关闭 | TS **不是 403**，而是禁用注入，上游收到 fake | 开/关两模式 CLI header/body 差分通过 |
| SigV4 默认策略 | 普通 header SigV4 可重签；streaming/presigned/sigv4a 默认 deny；未知或真实 key 不处理 | 三种不可重签形状 deny/passthrough、streaming 403 文本逐字通过；本轮移除其额外 violation，403 语义不变 |
| SigV4 重签 | pair 的 access key injectHosts 门控；真实 secret HMAC，注入 session token；签真实 body | S3/非 S3、literal body/UNSIGNED-PAYLOAD、特殊 query、真实 session token 注入，Python 独立 HMAC 重算均通过 |
| SigV4 URL 编码 | RFC3986，不把 + 变空格；编码 !'()*；非 S3 二次编码；S3 原 path | TS pure-vector 差分通过 |
| maskDuplicates | 原文 span、长 capture 优先、复用 sentinel、无递归替换 | 5 个 TS/Rust pure-vector 差分通过，含中文 |
| 违规归属 | base64(commandId ?? command 前100 UTF-16 units)，注册 id 解析回完整命令；缺载体不归属 | TS manager 与 Rust fixture 三类 event 精确匹配；并发 HTTP + SOCKS 独立测试通过 |
| ignoreViolations | '*' 全局 pattern substring；其他 key 为 command substring，再匹配 line substring | fixture 精确匹配；不同命令不串扰、全局抑制、命令抑制通过 |
| 注解 | stderr + 换行 + sandbox_violations 标签和逐行 deny 文本 | API fixture 字符串精确匹配；CLI 与 TS 一样不自动打印此 API 注解 |
| control-fd sigv4 | 合法新 config 生效，坏行保留旧配置 | 含完整 credentials 或仅 sigv4 均接受；deny→passthrough→坏行→deny 往返通过 |
| 其他 credentials 热更新 | updateConfig 不重建初始化 registry、env、已启动代理的 plaintext gate；下次 wrap 才能重建部分限制 | 当前 CLI child/env/registry 保持初始状态；更新 env 条目并不撤销已注册注入，CLI 差分通过；不得解释成凭证撤销接口 |
| 回归 | 默认配置、TLS、excludeDomains、maxTunnels、清理、407 | 本轮 CLI 差分通过；workspace 的既有代理/TLS 测试也通过 |

## 本轮缺陷逐项对照与差异清单

| 项目 | 修复前 Rust | TS / 修复后 Rust 实测 | 结论 |
|---|---|---|---|
| 构建完整性 | `--locked` exit 101 | Cargo 正常同步 lock 后 `cargo build -p srt --release --locked` exit 0 | PASS |
| UTF-16 归属 key | `echo ` + 94×a + 😀 边界截断丢掉孤立代理对，99 字符 | TS Bun、TS Node、Rust 均 100 UTF-16 units / 100 字符，末尾 U+FFFD | FAIL → PASS |
| streaming SigV4 违规 | 403 同时记录 `deny http-request` | 两侧 403、0 events、annotate=`stderr`，上游无 HTTP 请求 | FAIL → PASS |
| header 含换行 | 403 + `blocked-by-sandbox-runtime` | Bun、Node、Rust 均 502，body=`Bad Gateway`，无 `X-Proxy-Error`，上游 0 请求 | FAIL → PASS |
| 非法 JWT + maskClaims | 误报 claims 缺失 | 5 个 JWT 诊断向量逐字相同；非法 payload 为 `value did not verify as a JWT` | PASS |
| file JWT + maskClaims 无匹配 | 缺 maskable claims 描述 | warn/deny/error × whole/claims 共 6 项 exit/stderr 逐字相同，包含 `matched no verified JWT with maskable claims (maskClaims: ["secret"])` | PASS |
| extract undefined 捕获组 | 缺 pattern/offset，额外 local proxy 包装 | 两侧 exit 1，`Error: extract pattern /key=(\w+)?/ matched at offset 0 but capture group 1 is undefined — group 1 must capture the credential value on every match.`；Rust 单测另测 emoji 前缀的 UTF-16 offset=2 | PASS |

### 本轮复跑方式与证据边界

```bash
cargo build -p srt --release
cargo build -p srt --release --locked
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
PYTHONDONTWRITEBYTECODE=1 python3 xtask/phase4b1/rerun_verification.py
```

包装器执行原 `/tmp/srt-verify-phase4b1/` 的 `run14.py`、`run15.py`、`run1.py`、`run2.py`、`run3.py`、`control.py`、`regression.py`、`run12.py`、`run13.py`、`run6.py`，以及 `attrib_ts.mjs`、`attrib3_ts.mjs`、`rsattr/src/main.rs`。原 upstream 已退出，因此临时启动原 `upstream.py`，仅在 Python 内存给 `lib.HTTP_PORT/HTTPS_PORT` 赋动态端口；退出时终止服务。原脚本的输出在内存捕获，只落盘安全观测与公开诊断。所有验证脚本、客户端及 rsattr 源码复跑前后 SHA256 不变（`scripts_unchanged: true`）；不修改 /tmp 验证脚本。

原 `attrib3_ts.mjs` 直接 spawn 时使用的并非实际 wrapped command 的 masked env，本轮复跑首次请求为 200，不能证明 streaming 拒绝；保留原样执行但不将其 0 events 当作拒绝测试。补充 `xtask/phase4b1/streaming_attribution.ts` 使用 `wrapWithSandbox()` 的真实命令及环境，与原 Rust `rsattr` 对照，才获得 **403 / 0 events / stderr 不加注解**。另有 Rust in-process TLS 回归覆盖上游不接收请求。`run15.py` 原样只有 Node astral 输出，包装器额外对 Bun/Rust 发相同 CLI 命令并解码 username，不保存代理 URL/token。

`run2.py` 的 Bearer 模板留下单层 `{}`，本轮按实际模板比较 `Bearer {原JWT}`；`passthrough` 的 access key/session 仍会普通替换为真实值，但保留 placeholder secret 的签名，独立 HMAC 验证不通过（两侧相同）；不能将“placeholder 签名”误写为“所有 header 都保留 placeholder”。

### 回归抽查

| 范围 | 本轮证据 |
|---|---|
| env mask/deny | 两侧子进程无真实值、deny 变量不存在 |
| injectHosts | localhost 收到真实 header；127.0.0.1 非 injectHost 保留 fake |
| JWT | header/公开 claim 保留，敏感 claim 假值，上游原 token |
| SigV4 重签/deny/passthrough | unsigned/literal 独立 HMAC 通过；streaming 403；passthrough 200 且不使用真实 secret 重签 |
| 违规归属 / ignoreViolations | 原 TS `attrib_ts.mjs` 四项 ignore 均 true；Rust 并发 HTTP/SOCKS 单测及 `attribution_fixture` 3 events/注解/全局抑制通过 |
| control-fd sigv4 | TS/Rust 完全相同：403→200→坏配置仍200→403→only sigv4 200；警告不含真实值 |
| 清理 | 两侧 bundle 删除、端口关闭；default/exclude/maxTunnels 观测一致 |

### 明确保留的差异

- **安全正向偏离**：Rust violation 文本对真实凭证输出 `[REDACTED]`，TS 保留原样；不削弱脱敏。
- **外部代理 + masked env**：Rust 明确拒绝，TS 以哨兵运行；保留 fail-closed。
- **未实现配置**：Rust 确定性拒绝，TS 忽略部分未知 key；不增加占位放行。
- **`-d` 缺少 `SandboxDebug` 行**：Phase 1 已知，本轮登记、不扩展 debug 架构。
- **上游 Connection**：TS 常见 keep-alive、Rust close，属于已观察到的外观差异；本轮不改。
- **文件缺失等诊断**：Rust stderr 警告比 TS debug 更响亮，仍保留，不作为逐字等价声明。

## 最小复现

在仓库根运行（所有生成的 bundle/中间文件放 /tmp）：

```bash
bun build --target=node --format=esm --outfile=/tmp/srt-phase4b1-node.mjs src/cli.ts
cargo build -p srt --release --locked
PYTHONDONTWRITEBYTECODE=1 python3 xtask/phase4b1/run.py --node /tmp/srt-phase4b1-node.mjs > /tmp/srt-phase4b1-diff.json

bun build --target=node --format=esm --outfile=/tmp/srt-phase4b1-vectors.mjs xtask/phase4b1/vectors.ts
node /tmp/srt-phase4b1-vectors.mjs > /tmp/srt-phase4b1-vectors-ts.json
cargo run -p srt-proxy --example credential_vectors > /tmp/srt-phase4b1-vectors-rust.json

bun build --target=node --format=esm --outfile=/tmp/srt-phase4b1-attribution.mjs xtask/phase4b1/attribution.ts
env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy node /tmp/srt-phase4b1-attribution.mjs > /tmp/srt-phase4b1-attribution-ts.json
cargo run -p srt-proxy --example attribution_fixture > /tmp/srt-phase4b1-attribution-rust.json
PYTHONDONTWRITEBYTECODE=1 python3 xtask/phase4b1/summarize.py --out /tmp/srt-phase4b1-summary.json
```

主 harness 自建测试 CA/leaf、本地 TLS/HTTP upstream；两侧用 NODE_EXTRA_CA_CERTS 信任；CLI 子进程通过私有 stdout 管道交还 bundle、proxy URL 和假值。证据只保留断言结果、公开诊断和违规文本，不保存代理 token、请求凭证或私钥。测试使用的都是明确 fixture 假密钥。

注意：根 lock 已通过 Cargo 正常同步，后续验收使用 `--locked`；不得再恢复不完整的旧 lock。

## 剩余项与已知限制

1. **未完成全域等价证明**：未跑全部 AWS 官方向量；64 MiB 上限的真实网络上传/超限 drain 行为、所有非法 JWT base64 容错、ECMAScript UTF-16 正则极端构造和重叠 captures 尚未做完整差分。现有 ASCII/中文捕获、特殊 URL、签名重算不能证明这些边界。
2. **JWT 诊断边界**：本次已对齐非法 JWT + maskClaims 与文件 JWT 无匹配的已确认细分诊断（5 + 6 项实测）；不据此承诺所有畸形 JWT/base64 容错输入等价。
3. **额外 fail-closed 边界**：外部 httpProxyPort+socksProxyPort 模式无法由本地 registry 注入，出现已 mask 的 env 时 Rust 明确拒绝；未以占位方式发真实值。外部 mitmProxy/parentProxy/filterRequest/decider/seccomp 等仍确定性拒绝。
4. **凭证生命周期**：仅内存保存，不承诺释放时内存 zeroize；control 更新不是 credential registry 动态撤销/轮换机制，与 TS 当前 CLI session 语义一致。
5. **SBPL monitor**：CLI 未开启 seatbelt log stream，与 TS 默认 initialize 参数一致；本次违规归属主路径为 HTTP/SOCKS proxy deny；未新增独立 macOS 日志监视器。
6. **超限拒绝细节**：body buffer 限制生效于替换后字节；超限 403 文案对齐 TS，但中途读失败或超限后的网络 drain/连接复用未完整对齐，仍 fail-closed。
7. **既有 Phase 4a harness**：额外运行 `xtask/phase4a/cli_regressions.py`；其 TLS/证书/私钥等检查执行到最终 unsupported 检查，最后因为旧的“credentials 非空必须拒绝”断言失败。未修改该旧 harness，未把这套整体计为 PASS；本轮单独保留默认/TLS/exclude/maxTunnels/cleanup 的 PASS。
8. 明确不做：Phase 4b2 srt proxy/decider/lifeline、外部 MITM、parentProxy、Linux mask、Windows；没有实现这些功能的占位放行。
