# MC-AuthKit

[![Verify](https://img.shields.io/github/actions/workflow/status/SilexMC/MC-AuthKit/verify.yml?branch=main&style=flat-square&label=verify)](https://github.com/SilexMC/MC-AuthKit/actions/workflows/verify.yml)&emsp;[![crates.io](https://img.shields.io/crates/v/mc-authkit?style=flat-square)](https://crates.io/crates/mc-authkit)&emsp;[![docs.rs](https://img.shields.io/docsrs/mc-authkit?style=flat-square)](https://docs.rs/mc-authkit)&emsp;[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)&emsp;[![MSRV: 1.88](https://img.shields.io/badge/rustc-1.88%2B-orange?style=flat-square)](Cargo.toml)

[中文](#zh-cn)

A pure Rust Minecraft authentication library (`mc-authkit`) built for desktop launchers, covering Microsoft accounts, Yggdrasil / authlib-injector servers, and offline accounts without coupling to bot logic, filesystem caches, or UI frameworks.

## Installation

Add `mc-authkit` to your `Cargo.toml`:

```toml
[dependencies]
mc-authkit = "2.0"
```

To enable the optional local `127.0.0.1` callback server for Microsoft Authorization Code + PKCE:

```toml
[dependencies]
mc-authkit = { version = "2.0", features = ["loopback-server"] }
```

For offline-only builds with zero HTTP or async runtime dependencies:

```toml
[dependencies]
mc-authkit = { version = "2.0", default-features = false, features = ["offline"] }
```

## Design Goals

- **Complete Launcher Protocols**:
  - **Microsoft**: Device Code Flow, Authorization Code + PKCE (`S256`), silent refresh token renewal, and strongly typed XSTS error codes (missing Xbox account, region restriction, adult verification, child family consent).
  - **Yggdrasil / authlib-injector**: ALI metadata discovery (`X-Authlib-Injector-API-Location` redirect resolution), `authenticate` / `refresh` / `validate` / `signout`, two-step multi-profile selection, and Base64 `prefetched` metadata generation.
  - **Offline**: Mojang-compatible `OfflinePlayer:<username>` UUIDv3 calculation.
- **Clean Boundaries**:
  - `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic` in library code, zero built-in file caching, zero hardcoded global `reqwest::Client`, zero stdout/browser side effects.
  - All account and token types implement `serde::Serialize` / `serde::Deserialize`; sensitive credentials are wrapped in `SecretToken` (`"[REDACTED]"` in `Debug`, `ZeroizeOnDrop` in memory).
  - Separate, composable state machines per authentication flow, converging on a unified `Account` enum.
  - All core types are `Send + Sync + 'static` and async operations yield `Send` futures.

## Feature Flags

| Feature | Default | Description |
| --- | --- | --- |
| `microsoft` | Yes | Microsoft OAuth2 (Device Code, Auth Code + PKCE, Refresh), Xbox Live, XSTS, and Minecraft Services flows |
| `yggdrasil` | Yes | Yggdrasil authentication and authlib-injector (ALI) metadata discovery |
| `offline` | Yes | Synchronous offline UUIDv3 account construction |
| `rustls-tls` | Yes | Enables `reqwest`'s `rustls-tls` backend |
| `native-tls` | No | Enables `reqwest`'s `native-tls` backend |
| `loopback-server` | No | Optional local `127.0.0.1` callback listener for Microsoft Auth Code + PKCE |

Building with `--no-default-features` compiles only the shared account and error models (`account`, `error`) with zero HTTP or async runtime dependencies.

## Quick Examples

### Offline

```rust
use mc_authkit::{Account, offline};

let account: Account = offline::authenticate("Steve")?.into();
assert_eq!(account.username(), "Steve");
```

### Microsoft (Device Code Flow)

```rust,no_run
use mc_authkit::microsoft::{MicrosoftAuth, MicrosoftAuthConfig};

# async fn run() -> mc_authkit::Result<()> {
let auth = MicrosoftAuth::new(
    reqwest::Client::new(),
    MicrosoftAuthConfig::new("your-azure-app-client-id"),
);

let prompt = auth.request_device_code().await?;
// Present prompt.verification_uri and prompt.user_code in your launcher UI.
let oauth_token = auth.poll_device_code(&prompt).await?;
let account = auth
    .complete_with_oauth_token(&oauth_token, |_step| {})
    .await?;
# let _ = account;
# Ok(())
# }
```

### Yggdrasil / authlib-injector

```rust,no_run
use mc_authkit::yggdrasil::{YggdrasilAuthOutcome, YggdrasilClient};

# async fn run() -> mc_authkit::Result<()> {
let http = reqwest::Client::new();
let (client, _metadata) = YggdrasilClient::discover(http.clone(), "https://example.com").await?;

match client.authenticate("player@example.com", "password", None).await? {
    YggdrasilAuthOutcome::Authenticated(account) => {
        let _ = account;
    }
    YggdrasilAuthOutcome::NeedsProfileSelection(pending) => {
        let profile_id = pending.available_profiles[0].id;
        let account = pending.select_profile(&http, profile_id).await?;
        let _ = account;
    }
}
# Ok(())
# }
```

## Examples

Run the included examples with `cargo run --example <name>`:

| Example | Required Features | Description |
| --- | --- | --- |
| `offline_login` | `offline` | Synchronous offline UUIDv3 account creation |
| `microsoft_device_code` | `microsoft` | Interactive Microsoft Device Code Flow (`MC_AUTHKIT_CLIENT_ID`) |
| `microsoft_pkce` | `loopback-server` | Microsoft Auth Code + PKCE with local `127.0.0.1` callback server |
| `yggdrasil_login` | `yggdrasil` | ALI metadata discovery, Yggdrasil login, profile selection, and validation |

## Documentation

Developer architecture, protocol specifications, known pitfalls, and implementation status live in [docs/README.md](docs/README.md).

## License

Licensed under the [MIT License](LICENSE).

<br>
<br>

---

<br>
<a id="zh-cn"></a>

# MC-AuthKit

面向桌面端 Minecraft 启动器的纯 Rust 认证库（`mc-authkit`），完整覆盖微软正版、Yggdrasil / authlib-injector 第三方认证与离线登录，不耦合机器人协议、本地文件缓存或 UI 框架。

## 安装

在 `Cargo.toml` 中添加 `mc-authkit`：

```toml
[dependencies]
mc-authkit = "2.0"
```

如需启用微软 Authorization Code + PKCE 的可选本地 `127.0.0.1` 回调服务器：

```toml
[dependencies]
mc-authkit = { version = "2.0", features = ["loopback-server"] }
```

仅需离线登录（零 HTTP 与异步运行时依赖）：

```toml
[dependencies]
mc-authkit = { version = "2.0", default-features = false, features = ["offline"] }
```

## 设计目标

- **完整的启动器认证协议**：
  - **微软正版**：支持 Device Code Flow、Authorization Code + PKCE（`S256`）、静默 `refresh_token` 续期，以及强类型 XSTS 错误码映射（无 Xbox 账号、地区不可用、成人验证、儿童家庭组授权）。
  - **Yggdrasil / authlib-injector**：支持 ALI 元数据自动探测（处理 `X-Authlib-Injector-API-Location` 重定向）、`authenticate` / `refresh` / `validate` / `signout`、两步式多角色选择，以及 Base64 `prefetched` 元数据编码。
  - **离线登录**：按 Mojang 规范计算 `OfflinePlayer:<username>` 的 UUIDv3。
- **清晰的工程边界**：
  - 全仓 `#![forbid(unsafe_code)]`，库内禁止 `unwrap`/`expect`/`panic`，无内置文件缓存、无硬编码全局 `reqwest::Client`、无 stdout 输出或自动拉起浏览器等副作用。
  - 所有账号与令牌模型均实现 `serde::Serialize` / `serde::Deserialize`；敏感凭据统一封装在 `SecretToken` 中（`Debug` 脱敏为 `"[REDACTED]"`，释放时自动 `ZeroizeOnDrop`）。
  - 各认证流程保持独立、可组合的状态机，最终汇聚到统一的 `Account` 枚举。
  - 所有核心类型均满足 `Send + Sync + 'static`，所有异步方法返回 `Send` Future。

## Feature Flags

| Feature | 默认启用 | 说明 |
| --- | --- | --- |
| `microsoft` | 是 | 微软 OAuth2（Device Code、Auth Code + PKCE、Refresh）、Xbox Live、XSTS 与 Minecraft Services 流程 |
| `yggdrasil` | 是 | Yggdrasil 认证与 authlib-injector（ALI）元数据探测 |
| `offline` | 是 | 同步离线 UUIDv3 账号构造 |
| `rustls-tls` | 是 | 启用 `reqwest` 的 `rustls-tls` 后端 |
| `native-tls` | 否 | 启用 `reqwest` 的 `native-tls` 后端 |
| `loopback-server` | 否 | 微软 Auth Code + PKCE 可选本地 `127.0.0.1` 回调监听服务器 |

使用 `--no-default-features` 编译时，仅包含共享账号与错误模型（`account`、`error`），零 HTTP 与异步运行时依赖。

## 快速上手

### 离线登录

```rust
use mc_authkit::{Account, offline};

let account: Account = offline::authenticate("Steve")?.into();
assert_eq!(account.username(), "Steve");
```

### 微软正版（Device Code Flow）

```rust,no_run
use mc_authkit::microsoft::{MicrosoftAuth, MicrosoftAuthConfig};

# async fn run() -> mc_authkit::Result<()> {
let auth = MicrosoftAuth::new(
    reqwest::Client::new(),
    MicrosoftAuthConfig::new("your-azure-app-client-id"),
);

let prompt = auth.request_device_code().await?;
// 在启动器界面向用户展示 prompt.verification_uri 和 prompt.user_code
let oauth_token = auth.poll_device_code(&prompt).await?;
let account = auth
    .complete_with_oauth_token(&oauth_token, |_step| {})
    .await?;
# let _ = account;
# Ok(())
# }
```

### Yggdrasil / authlib-injector

```rust,no_run
use mc_authkit::yggdrasil::{YggdrasilAuthOutcome, YggdrasilClient};

# async fn run() -> mc_authkit::Result<()> {
let http = reqwest::Client::new();
let (client, _metadata) = YggdrasilClient::discover(http.clone(), "https://example.com").await?;

match client.authenticate("player@example.com", "password", None).await? {
    YggdrasilAuthOutcome::Authenticated(account) => {
        let _ = account;
    }
    YggdrasilAuthOutcome::NeedsProfileSelection(pending) => {
        let profile_id = pending.available_profiles[0].id;
        let account = pending.select_profile(&http, profile_id).await?;
        let _ = account;
    }
}
# Ok(())
# }
```

## 示例程序

使用 `cargo run --example <name>` 运行内置示例：

| 示例 | 所需 Feature | 说明 |
| --- | --- | --- |
| `offline_login` | `offline` | 同步离线 UUIDv3 账号创建 |
| `microsoft_device_code` | `microsoft` | 交互式微软 Device Code 登录（需配置 `MC_AUTHKIT_CLIENT_ID`） |
| `microsoft_pkce` | `loopback-server` | 微软 Auth Code + PKCE 配合本地 `127.0.0.1` 回调服务器 |
| `yggdrasil_login` | `yggdrasil` | ALI 元数据探测、Yggdrasil 登录、多角色选择与令牌校验 |

## 文档

架构说明、协议规范、已知坑点与实现进度详见 [docs/README.md](docs/README.md)。

## 许可证

基于 [MIT License](LICENSE) 开源。
