# sandbox-runtime-rs

Anthropic [sandbox-runtime](https://github.com/anthropics/sandbox-runtime) v0.0.83 的 Rust 单二进制移植，通过操作系统沙箱与网络代理限制子进程的文件系统和网络访问。

## 平台状态

| 平台 | 状态 |
| --- | --- |
| macOS arm64（Apple Silicon） | 已验证 |
| Linux x86_64 | 已验证 |
| Linux arm64 | 已验证 |
| Windows x64 | 可构建，运行能力 **UNVERIFIED**（未验收） |

## 安装

### mise / ubi

以下安装方式已实测：

```sh
mise use -g 'ubi:KonghaYao/sandbox-runtime-rs[exe=srt]@latest'
srt --version
```

固定版本：

```sh
mise use -g 'ubi:KonghaYao/sandbox-runtime-rs[exe=srt]@v0.0.83-rs.2'
```

`exe=srt` 用于选择归档中的可执行文件，而不是仓库名。mise 的 ubi backend 已弃用，但仍可使用；如版本列表未更新，可运行 `mise cache clear` 刷新版本缓存后重试。

### 发布资产与校验和

从本仓库的 GitHub Releases 选择对应平台的归档：

| Target | 资产名 |
| --- | --- |
| `aarch64-apple-darwin` | `srt-aarch64-apple-darwin.tar.gz` |
| `x86_64-unknown-linux-gnu` | `srt-x86_64-unknown-linux-gnu.tar.gz` |
| `aarch64-unknown-linux-gnu` | `srt-aarch64-unknown-linux-gnu.tar.gz` |
| `x86_64-pc-windows-msvc` | `srt-x86_64-pc-windows-msvc.zip` |

每份归档都有对应的 `<asset>.sha256` 文件。下载两者后，先校验再解压；例如：

```sh
# macOS
shasum -a 256 -c srt-aarch64-apple-darwin.tar.gz.sha256
# Linux x86_64
sha256sum -c srt-x86_64-unknown-linux-gnu.tar.gz.sha256
```

Windows 可用 PowerShell 的 `Get-FileHash -Algorithm SHA256` 计算归档摘要，并与 `.sha256` 文件中的值比较。发布 Windows 资产不代表其运行能力已验证。

### 从源码构建

使用 `rust-toolchain.toml` 指定的 Rust 工具链：

```sh
cargo build -p srt --release --locked
# 可执行文件：target/release/srt（Windows 为 srt.exe）
```

也可使用 `mise run build`、`mise run test` 和 `mise run lint`，任务定义见 [mise.toml](mise.toml)。Rust 二进制运行不需要 Node 或 Bun；Linux 沙箱仍需要宿主提供 `bubblewrap` 等平台依赖。

## 用法

```sh
srt --version
srt -c 'echo hello'
srt -s <config> -c '<cmd>'
srt proxy --help
```

`-s` 指定 JSON 配置，配置沿用上游的 `network`、`filesystem`、`credentials` 等字段。运行 `srt --help` 查看完整选项。独立代理的命令行、decider 协议 v1 与安全模型见 [docs/srt-proxy.md](docs/srt-proxy.md)。

## 安全模型

- **操作系统隔离**：macOS 使用 Seatbelt（`sandbox-exec`）限制文件系统和网络；Linux 使用 `bubblewrap`（bwrap）命名空间与挂载隔离，并通过 seccomp 限制系统调用。
- **网络代理**：HTTP / SOCKS 流量经 mux 代理入口按域名、端口及策略检查；代理不是操作系统级网络隔离的替代品。
- **MITM 与凭证**：按配置执行 TLS 终止、请求检查、敏感请求头清理及凭证注入。CA 私钥和真实凭证应由可信宿主管理，不应暴露给沙箱内工作负载；默认不向明文 HTTP 注入敏感凭证。
- **Fail-closed**：无法建立所需隔离、无法取得有效授权或 decider 超时、断开及违反协议时，拒绝相应操作，不静默降级为无隔离或无策略转发。

### 已知限制

- **Windows 运行未验收**：x64 可构建，但安装、UAC、WFP、ACL、登录及命令执行等运行能力均为 **UNVERIFIED**。
- **少量行为差异**：不承诺与上游所有边界行为逐字等价。例如 macOS 的 `allowLocalBinding` 更严格：允许本地绑定不等于放开对所有 localhost 端口的出站访问；Linux 的部分文件系统边界和错误文案也存在差异。
- **P0：mandatory deny 的 rename 绕过**：Rust 移植与上游共有的已知安全问题，需上游修复。在修复前，不应将 mandatory deny 视为能抵御所有重命名场景的完整保护；高风险工作负载应结合额外的隔离边界与最小宿主权限。

## 开发

```sh
cargo test --workspace --locked
```

TS 行为差分 golden 位于 `testdata/ts-golden/`，测试读取已提交的静态 JSON，不需要在每次测试时运行 TypeScript。语料生成方法及 Linux seccomp 探针用途见 [testdata/README.md](testdata/README.md)。

## License & attribution

本项目使用 [Apache License, Version 2.0](LICENSE)，派生自 Anthropic 的 [sandbox-runtime](https://github.com/anthropics/sandbox-runtime) v0.0.83。Rust 移植包含对原 TypeScript 实现的修改与重实现；上游署名及移植版权声明见 [NOTICE](NOTICE)。
