# Architecture

## Design Philosophy

`mc-authkit` separates protocol mechanics from launcher policy:

- **Per-flow state machines, unified account output**: Offline login is synchronous, Yggdrasil may pause for profile selection, and Microsoft login is a multi-stage async pipeline. Each flow exposes its native shape while converging on `Account`.
- **Zero hidden I/O or global state**: Callers inject `reqwest::Client`, own persistence (such as OS Keyring), and control browser launching and UI rendering.
- **Feature-isolated dependencies**: Enabling only `offline` compiles with zero HTTP or async runtime dependencies.

## Module Responsibilities

| Path | Responsibility |
| --- | --- |
| `src/lib.rs` | `#![forbid(unsafe_code)]`, feature-gated module exports, root re-exports (`Account`, `AuthError`, `jiff`, `uuid`, optional `reqwest`) |
| `src/account.rs` | `Account`, `OfflineAccount`, `MicrosoftAccount`, `YggdrasilAccount`, `Profile`, `Skin`, redacted `SecretToken` |
| `src/error.rs` | Layered `AuthError` (`thiserror`) and `XstsErrorCode` mapping |
| `src/offline.rs` | Pure synchronous Mojang UUIDv3 computation (`offline_uuid`, `authenticate`) |
| `src/microsoft/` | `MicrosoftAuth`, `config` (re-exported `MicrosoftAuthConfig`, `RpsTicketPrefix`, `Endpoints`, `MicrosoftAuthStep`), re-exported flow tokens/challenge types, `oauth`, `xbox`, `minecraft`, optional `loopback` |
| `src/yggdrasil/` | `YggdrasilClient`, `YggdrasilAuthOutcome`, `PendingProfileSelection`, `AliServerMetadata`, `ali`, internal wire `models` |

## Feature Matrix

- `--no-default-features`: Compiles core account and error models only (`account`, `error`) with zero HTTP or async runtime dependencies
- `default`: `microsoft`, `yggdrasil`, `offline`, `rustls-tls`
- `microsoft`: Enables `reqwest`, `base64`, `sha2`, `rand`, `url`, `tokio` (`time`)
- `yggdrasil`: Enables `reqwest`, `base64`, `url`
- `offline`: Enables `md-5` only
- `rustls-tls` / `native-tls`: Forwarded to `reqwest` so callers control the TLS stack
- `loopback-server`: Implies `microsoft` and enables `tokio/net` + `tokio/io-util` for `src/microsoft/loopback.rs`

## Core Invariants

1. **Memory safety**: `#![forbid(unsafe_code)]` crate-wide; `unwrap`, `expect`, and `panic` are denied by Clippy.
2. **Secret redaction and zeroization**: `SecretToken` formats as `"[REDACTED]"` in `Debug` and zeroizes its buffer on drop (`ZeroizeOnDrop`) while preserving `Serialize` / `Deserialize` for caller-managed encrypted storage.
3. **Cancellation**: Async flows rely on standard Rust future cancellation (dropping the future cancels polling and pending HTTP requests) rather than forcing a bespoke cancellation token type.
4. **No hardcoded client ID**: `MicrosoftAuthConfig::new` requires an explicit caller-supplied Azure App `client_id`.
5. **Async executor compatibility**: Core public types are `Send + Sync + 'static` and all core `async fn` operations return `Send` futures (verified in `tests/api_contracts.rs`).
