# MC-AuthKit

[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![MSRV: 1.88](https://img.shields.io/badge/rustc-1.88%2B-orange?style=flat-square)](Cargo.toml)

A pure Rust Minecraft authentication library (`mc-authkit`) built for desktop launchers, covering Microsoft accounts, Yggdrasil / authlib-injector servers, and offline accounts without coupling to bot logic, filesystem caches, or UI frameworks.

## Design Goals

- **Complete Launcher Protocols**:
  - **Microsoft**: Device Code Flow, Authorization Code + PKCE, refresh token renewal, and strongly typed XSTS error codes (missing Xbox account, region restriction, adult verification, child family consent).
  - **Yggdrasil / authlib-injector**: ALI metadata discovery (`X-Authlib-Injector-API-Location` redirect resolution), `authenticate` / `refresh` / `validate` / `signout`, multi-profile selection, and Base64 `prefetched` metadata generation.
  - **Offline**: Mojang-compatible `OfflinePlayer:<username>` UUIDv3 calculation.
- **Clean Boundaries**:
  - `#![forbid(unsafe_code)]`, zero built-in file caching, zero hardcoded global `reqwest::Client`, zero stdout/browser side effects.
  - All account and token types implement `serde::Serialize` / `serde::Deserialize` and redact sensitive tokens in `Debug` output.
  - Separate, ergonomic state machines per authentication flow, converging on a unified `Account` type.
  - Offline-only builds have zero HTTP or async runtime dependencies.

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

## Quick Example (Offline)

```rust
use mc_authkit::offline;

let account = offline::authenticate("Steve")?;
assert_eq!(account.username, "Steve");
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
