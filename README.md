# MC-AuthKit

[![Crates.io](https://img.shields.io/crates/v/mc-authkit?style=flat-square)](https://crates.io/crates/mc-authkit)
[![Docs.rs](https://img.shields.io/docsrs/mc-authkit?style=flat-square)](https://docs.rs/mc-authkit)
[![CI](https://img.shields.io/github/actions/workflow/status/SilexMC/MC-AuthKit/verify.yml?branch=main&style=flat-square)](https://github.com/SilexMC/MC-AuthKit/actions/workflows/verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![MSRV: 1.88](https://img.shields.io/badge/rustc-1.88%2B-orange?style=flat-square)](Cargo.toml)

A pure Rust Minecraft authentication library (`mc-authkit`) built for desktop launchers, covering Microsoft accounts, Yggdrasil / authlib-injector servers, and offline accounts without coupling to bot logic, filesystem caches, or UI frameworks.

## Installation

Add `mc-authkit` to your `Cargo.toml`:

```toml
[dependencies]
mc-authkit = "1.0"
```

To enable the optional local `127.0.0.1` callback server for Microsoft Authorization Code + PKCE:

```toml
[dependencies]
mc-authkit = { version = "1.0", features = ["loopback-server"] }
```

For offline-only builds with zero HTTP or async runtime dependencies:

```toml
[dependencies]
mc-authkit = { version = "1.0", default-features = false, features = ["offline"] }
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
