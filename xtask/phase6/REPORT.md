# Phase 6：Windows 后端合入（受限首版）

## 结论

已合入 vendor `srt-win`、Windows 多调用 dispatch、install/uninstall 编排、backend 校验和基本 argv/env 执行路径。Windows GNU 的 check/release 构建成功；**没有 Windows 运行时，不宣称 Windows 行为验收通过**。默认本地代理与完整 session 文件授权尚未接通，本版不满足完整 Phase 6 TS 行为等价验收；相关请求明确拒绝，不作占位放行。

根 `Cargo.lock` 当前已与 `testdata/phase6/Cargo.lock.candidate` 一致（SHA-256 `4b5447eb...a695a2`），根仓库 `cargo build -p srt --release --locked` 通过。`testdata/phase6/*-evidence.json` 是 lock 更新前的历史证据，其中 `original-lock` exit 101 只代表当时状态，不再代表当前工作区。

## 修改文件

| 文件 | 用途 |
|---|---|
| `crates/srt/Cargo.toml` | Windows-only `srt-win` path 依赖；Unix-only proxy/nix/base64 |
| `crates/srt/src/main.rs` | Windows 上优先按 argv[1] sentinel 或 argv[0] 的 srt-win(.exe) 路由，传完整 args_os |
| `crates/srt/src/cli/{mod.rs,windows_args.rs}` | 保留根解析/非 Windows 拒绝；Windows 路由真实管理实现 |
| `crates/srt/src/cli/windows_management.rs` | install/uninstall、UAC exit 10→2、status、非提升 profile grant、超时与失败码 |
| `crates/srt/src/cli/proxy_args.rs` | Windows inherited-fd proxy 明确拒绝；Unix 原路径保留 |
| `crates/srt/src/manager/{mod.rs,run.rs,backend.rs}` | 平台隔离、Windows HOME fallback、control-fd 拒绝、MXC/未知 Windows 键检查 |
| `crates/srt/src/manager/windows.rs` | profile/user gate、session 注册、WFP 行为探测、无 host shell spawn、revoke 后才 restore |
| `crates/srt/tests/windows_dispatch.rs` | 仅 Windows 的无副作用 sentinel/help 与 MXC 拒绝测试 |
| `crates/srt-core/src/config/loader.rs` | 用 ErrorKind::NotFound 判断缺失配置，避免 Windows 原生错误码与 POSIX errno 混用 |
| `crates/srt-platform/Cargo.toml` | nix/signal-hook 只在 Unix 依赖 |
| `crates/srt-platform/src/lib.rs` | 导出可在宿主测试的 Windows 纯函数模块 |
| `crates/srt-platform/src/windows.rs` | helper 解析、backend/路径/端口/profile/WFP 校验、argv/env、管理参数、错误常量 |
| `crates/srt-platform/src/windows/process.rs` | Windows-only 子进程、有限输出读取、超时、ACL stdin |
| `crates/srt-platform/tests/windows.rs` | 12 个宿主可运行纯函数测试 |
| `xtask/phase6/validate.py` | 唯一 /tmp 副本构建与证据收集；Windows 模式 unset `RUSTUP_TOOLCHAIN` 跟随 1.98.1；不写根 lock/vendor |
| `testdata/phase6/` | 候选 lock、三平台历史结果、`windows-1.98.1-build.log` 与 `windows-validate-1.98.1.log` |

未修改 TS `src/`、`test/`、`package.json`、`vendor/`；根 manifest 未修改，根 `Cargo.lock` 当前已等于候选（本轮未再修改）；未执行 git add/commit/config。`git diff --exit-code -- src test package.json vendor` 返回 0。

## 实际构建与测试

完整命令和 exit code（历史 evidence，lock 更新前）：`testdata/phase6/{macos,linux,windows}-evidence.json`；原始输出：同目录 `*-logs/`。当前 1.98.1 复核见下文。

| 检查 | macOS aarch64 | Linux aarch64 容器 | Windows x86_64 GNU 交叉 |
|---|---|---|---|
| 工具链 | 1.98.1 | 1.98.1 | 1.98.1（仓库 `rust-toolchain.toml`） |
| `cargo fmt --check` | PASS | PASS | 共用源文件，无单独运行 |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS | PASS | 未运行 |
| 默认并行 `cargo test --workspace` | **90 passed / 0 failed**（最终验收复跑 92） | **98 passed / 0 failed**（最终验收复跑 91） | **未运行** |
| 其中 Windows 纯函数 | **12 passed** | **12 passed** | 编译成功、未运行 |
| `cargo build -p srt --release --locked`（当前根 lock = 候选） | PASS | PASS | **PASS**（1.98.1 交叉，见下） |
| `cargo check -p srt --target x86_64-pc-windows-gnu` | 不适用 | 不适用 | **PASS**，包含 srt-win |
| `cargo build -p srt --target x86_64-pc-windows-gnu --release --locked` | 不适用 | 不适用 | **PASS**，包含 srt-win / rusqlite / bundled sqlite |
| `cargo test -p srt --test windows_dispatch --target x86_64-pc-windows-gnu --no-run --locked` | 不适用 | 不适用 | **历史 PASS（1.100.0，未运行）** |
| `cargo test -p srt-platform --test windows --target x86_64-pc-windows-gnu --no-run --locked` | 不适用 | 不适用 | **历史 PASS（1.100.0，未运行）** |

本轮 2026-12-01 复核只重跑了 1.98.1 的 `cargo build ... --locked`；其余 Windows 行保留 1.100.0 时代 evidence 的结论，未在本轮复跑。

Windows-only 测试的编译日志为 `testdata/phase6/windows-tests-build.log`。没有新增自动执行 install/uninstall 的 Windows 测试，避免测试隐式修改账户/WFP。

macOS release exit 0，仍有既有 `rust-objcopy` 缺 `libLLVM.dylib` 的 strip 警告。vendor 子 manifest 的 release profile 被根 workspace 忽略，Cargo 给出警告；不修改 vendor。Windows 工具链的 host prepare 编译既有 proxy 时会提示 fetch_update 废弃，实际 Windows 目标不编入 proxy。

测试计数按各 suite 最外层结果求和；TLS suite 自身派生进程的 filtered 子结果不重复计数。Linux 以 privileged 容器运行，不能推导任意 Linux 主机的 namespace 支持。

### 可复现命令

```sh
# 宿主：副本内构建并校验 lock，产出日志；--export-lock 重写候选 lock
python3 xtask/phase6/validate.py macos --export-lock

# Linux：只读挂载，实际操作都在容器 /tmp 副本
# 镜像需有 python3、Rust 1.98.1/rustfmt/clippy 与已有 Linux 测试依赖。
docker run --rm --privileged \
  -v /Users/konghayao/code/ai/sandbox-runtime:/src:ro \
  srt-linux-rust bash -lc \
  'export PATH=/usr/local/cargo/bin:$PATH; python3 /src/xtask/phase6/validate.py linux'

# Windows GNU：不要设置 RUSTUP_TOOLCHAIN；镜像的 Windows target 属于仓库固定的 1.98.1。
docker run --rm \
  -v /Users/konghayao/code/ai/sandbox-runtime:/src:ro \
  srt-win-cross bash -lc \
  'export PATH=/usr/local/cargo/bin:$PATH; python3 /src/xtask/phase6/validate.py windows'
```

Windows 脚本设置：清除 `RUSTUP_TOOLCHAIN`（跟随 `rust-toolchain.toml` 1.98.1）、`CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc`、`AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar`、`CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc`。sqlite/cc 没有阻碍本次 GNU 构建。不声称 MSVC 构建通过。

初次容器检查遇到 `/work` 已存在导致 `cp -a /src /work` 多嵌套，随后改用 `cp -a /src/. /work/`；历史记录曾误设 `RUSTUP_TOOLCHAIN=1.100.0`（该版本未安装 Windows target，会 E0463），现已改为跟随仓库固定的 1.98.1。一次 Linux fmt 检查拿到了与宿主格式化并发的旧快照而失败；重新采集格式化后的完整快照，fmt/clippy/test/build 均通过，最终 evidence 仅指向该次结果。

根 lock 与候选 lock SHA-256 均为 `4b5447eb912262b2d9d3ca86401dcee8f52eab50e17d3ab654be2aeb17a695a2`；历史原 lock `367c8d184aebfd2ebfdd57fd4454304527476a87dd95adbc57d55fc4ecf58f98` 已不再使用。

### 1.98.1 交叉构建复核（2026-12-01）

```sh
docker run --rm -v "$PWD:/src:ro" srt-win-cross bash -lc '
  set -eu; rm -rf /work && cp -a /src/. /work && cd /work;
  export PATH=/usr/local/cargo/bin:$PATH; unset RUSTUP_TOOLCHAIN;
  export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc;
  export AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar;
  export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc;
  cargo build -p srt --target x86_64-pc-windows-gnu --release --locked'
```

结果：exit 0。工具链 `rustc 1.98.1 (48a229cea 2026-09-01)` / `cargo 1.98.1 (797e8a9bc 2026-08-05)`；`Finished release profile ... in 33.40s`；产物 `target/x86_64-pc-windows-gnu/release/srt.exe`，`PE32+ executable (console) x86-64 ... for MS Windows`。原始输出：`testdata/phase6/windows-1.98.1-build.log`。

修正后的复现入口 `python3 /src/xtask/phase6/validate.py windows` 同样 exit 0；其中根 lock 的 `cargo build -p srt --release --locked` 在 /tmp 副本中 16.99s 完成，后续 Windows check/build 通过（该脚本的 Windows build 未带 `--locked`）。日志：`testdata/phase6/windows-validate-1.98.1.log`。

## TS 静态对照矩阵

“静态一致”只指列出的参数/常量/文本，不代表系统行为已验证。

| 契约 | TS 位置 | Rust 状态 |
|---|---|---|
| 完整 argv、sentinel 去除、内部 UAC/logon 重入 | vendor `src/cli.rs:47–85` | 静态一致；原样调用 `run_from_args(args_os)`；UNVERIFIED 运行 |
| 外部 helper 也带 `--srt-win` | windows utils `788–803` | 一致；不存在路径文案一致；默认自身为用户要求的单文件差异 |
| 非 Windows 管理命令 | 原 Rust Phase 1 | 固定原拒绝文案不变；CLI golden 通过 |
| install 与 profile grant 参数分离 | utils `2263–2275`、`3950–3956` | install 只带 WFP/user 选项；profile 为 `profile grant --json --exclude/--include`，纯函数测试 |
| UAC cancel | CLI `265–269`、`316–318`；utils `2294–2301` | vendor exit 10→CLI exit 2；取消文本一致；UNVERIFIED UAC |
| uninstall 成功 | CLI `320` | `WFP filters and \`srt-sandbox\` account removed.` 一致 |
| install 成功摘要 | CLI `271–290` | 同一字段结构；profile skip 详细原因/notice 简化，文案 **DIFF** |
| install 失败 | utils `2303–2342` | 12/13/14/17 错误分类一致、CLI exit 1；详细原因文本简化且不复述原始输出，**DIFF** |
| shell-string wrapper 拒绝 | manager `3068–3072` | 错误 message 逐字一致；Rust 带 backend_unsupported 分类 |
| argv 隔离 | utils `4434–4477` | exe/sentinel/exec、quiet、held-by、write-restricted-token、各 fs flag、env、`--`、目标独立参数；无 host shell |
| CLI 默认 positional | CLI `574–578`、`681–684` | TS quote 后交 inner shell；Rust 保留原 operands 直接 exec，避免 POSIX quote 在 cmd 失真，**已登记 DIFF** |
| `-c` | utils `451–458`、`4476–4477` | `%SystemRoot%\System32\cmd.exe /d /s /c`，command 单个 argv 元素 |
| shell 自定义对象/PowerShell/Bash normalizer | utils `451–531` | CLI 无此参数；非 CLI 库 API 不移植，额外 shell normalizer 未实现 |
| env 大小写合并、代理拼写 | utils `4527–4550` | 纯函数测试通过；子进程只 overlay PATH/PATHEXT/profile 白名单/生成变量/git，不转发宿主 USERPROFILE/私密 env |
| TMPDIR / NO_PROXY | utils `4399–4415` | 不把 TMPDIR/NO_PROXY 传入 sandbox child；allowLoopback 时仅 `localhost,127.0.0.1,::1` |
| git config | utils `4421–4432` | cwd safe.directory + OpenSSL；write roots 构造器可带，session write grants 仍拒绝 |
| Windows proxy 默认端口 | utils `211–220` | 60080–60089；端口 1 保留；不在段内或非整数拒绝（更严格范围检查） |
| command line 长度 | utils `4479–4494` | UTF-16 `sum(len+3)>30000` 拒绝，错误 message 同形，emoji 测试通过 |
| profile env | utils `3513–3526`、`4323–4338` | 同 6 项白名单、record_version=1，当前记录才可用；**none 也拒绝，比 TS 更严格** |
| WFP 验证 | utils `1499–1640`、`1682–1756` | 绑定段外 listener、write-restricted token、匹配 loopback、exit 0 还要求 plain=blocked；open loopback 额外要求 connected；错误说明/残余 warning 不完整 |
| 结构化错误 | utils `2926–3012` | 5 种 JSON code 解析的纯函数测试通过；真实 exec stderr 原样继承、不捕获或重写，以保留 child 输出/退出码 |
| profile busy / session end | utils `869–879` | 25/26 常量一致；exec 直接传播 vendor code，UNVERIFIED |
| 清理顺序 | manager `544–551`；utils `3301–3353` | revoke code=0 且 JSON 各行已释放才 restore；未知/缺失结果拒绝 restore；真实 ACL 清理 UNVERIFIED |
| MXC | mxc utils `20–28`；计划 D Phase 6 | 整体 backend_unsupported，绝不导入 SDK/回落；与用户范围一致 |

## 尚未完成与确定性拒绝

| 能力 | 当前处理与后续工作 |
|---|---|
| Windows 本地 HTTP/SOCKS/mux 代理 | 明确拒绝；目前仅接受显式 HTTP+SOCKS 外部代理端口且必须在 WFP permit range。外部代理的策略由部署方负责，如 TS 外部 proxy 模式；不宣称本进程过滤 allowedDomains |
| MITM、CA trust、credentials、JWT/SigV4 | 相关配置一律 backend_unsupported；vendor 原始 user trust-ca 路由可调用，但不作为 srt 执行能力承诺 |
| session allowRead/allowWrite、persistent write roots、完整 fs specificity ranking | 非空 allow 列表一律拒绝；只支持 denyRead/denyWrite 基本 exec 形式。构造器可产 write-root 参数，但 CLI 不授予未实现能力 |
| glob、UNC/device/rooted/drive-relative、ADS 路径 | 明确拒绝；literal 普通盘符路径、~/相对 cwd、缺失 deny、目录尾分隔符有纯函数覆盖；glob expansion 与 junction/path identity 实际语义待 Windows 验证 |
| filesystem.disabled | 明确拒绝，而不是忽略策略 |
| 自定义 sublayerGuid/wfpSublayerGuid/sandboxUser 的执行配置 | 明确拒绝；管理命令仍透传这些选项，原始 vendor status/exec 路由仍可用 |
| control-fd / inherited-fd `srt proxy` | Windows 明确拒绝；Unix 保留原路径 |
| Unix socket、Mach、AppleEvent、PTY、嵌套 namespace/seccomp | 请求不适用能力时明确拒绝 |
| profile 自动刷新/retry-stale、取消、session 与 grant 互斥的全错误映射 | 仍由 vendor 强制执行系统边界；Rust 仅 current gate、generic failure，完整 TS 文案/状态矩阵后置 |
| 已有环境上的 write grant/profile state 更替、partial cleanup | 不推断成功；unknown revoke 不 restore。完整 restore outcome 分类/重试待补 |
| 日志与原始 helper 诊断 | 不额外格式化 argv/env/secret；helper stderr 继承到终端以保留进度。外部 helper 属显式信任边界，不承诺恶意 exe 的输出安全 |

### TS 错误分类逐项登记

- 已有分类或 vendor 原样传播、但系统触发未运行：`srt_win_not_found`、`spawn_failed`、`srt_win_timeout`、`wfp_verify_bind_failed`、`wfp_verify_unparseable`、`wfp_fence_inactive`、`wfp_verify_inconclusive`、`wfp_loopback_mismatch`、`install_wfp_failed`、`install_user_failed`、`install_config_conflict`、`install_ambient_failed`、`install_timeout`、`install_failed`、`uninstall_failed`、`acl_grant_failed`、`profile_grant_failed`、`srt_win_outdated`、`profile_operation_in_progress`、`session_ended`、`argv_too_long`、`mapped_drive_cwd`、`seclogon_disabled`、`backend_unsupported`。
- JSON 错误目前使用 Rust 内部 `srt_win_failed` / `srt_win_json_invalid`，尚未改成 TS `srt_win_nonzero` / `srt_win_bad_json`；not-provisioned/setup-version 内部为 `user_not_provisioned` / `setup_version_mismatch`，TS 为 `not_provisioned` / `reinstall_required`，均 fail-closed，**文案/分类 DIFF**。
- `srt_win_cancelled`：无 API cancellation，后置，不伪造取消成功。
- `bin_shell_invalid`：无自定义 shell API，后置；CLI 仅 -c 默认 cmd 或 operands 直接执行。
- `srt_win_too_old`：未逐项识别旧 helper 不支持 --allow-loopback 的文案；通过 capability/user gate 或 vendor 失败拒绝，不回退。
- `trust_ca_failed`、`trust_ca_not_installed`、`trust_ca_thumbprint_mismatch`：MITM 拒绝，未接通。
- `acl_stamp_failed`：session deny 单独 stamp 未接通；基本 deny 由 exec 执行，vendor 非零原样传播。
- `profile_grant_outdated`：当前归入 profile_grant_failed；none/outdated/incomplete/未知格式全部拒绝，未做自动刷新。
- `profile_forget_failed`：srt 管理 API 未提供单独 forget；原始 `--srt-win profile forget` 由 vendor 执行。
- `kept_grants_in_use`、`profile_grant_blocked_by_session`：vendor 仍拒绝并输出原始错误，管理层仅 generic failure，未移植 held_by 的完整说明。
- `profile_exclusion_read_grant`：非空 session grant 被整体拒绝，不绕过 exclusion 检查。

## UNVERIFIED 与发布阻塞

1. **UNVERIFIED：** Windows 安装/卸载、UAC、logon re-spawn、账户/session SID、WFP 实际封锁/开放回环、ACL/junction/缺失路径占位、Job Object 与进程树生命周期、真实 env/终端/child code、profile grant/forget、外部 helper 兼容性。
2. **UNVERIFIED：** Windows-only 两个测试仅交叉编译，未运行；没有 TS/Windows 黑盒对照。macOS/Linux 的成功不能替代这些结果。
3. **RESOLVED（lock）：** 当前根 `Cargo.lock` 与候选一致，`cargo build -p srt --release --locked` 通过；Windows 运行仍 UNVERIFIED。
4. **PARTIAL：** 默认 Windows 执行缺本地代理、文件 allow grants 等能力，不能声称 Phase 6 全量完成。若要求默认 `srt echo hi` 在 Windows 可用，需要先接通 Windows proxy 与完整 session fs 管理，再在 Windows runner 验证。
5. GNU/1.98.1（仓库固定工具链）交叉构建通过；MSVC、全 workspace Windows tests 与实际运行未验收。
