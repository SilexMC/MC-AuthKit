# Changelog

All notable changes to `mc-authkit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-20

### Changed

- **Breaking**: Upgraded publicly re-exported `jiff` dependency from `0.2` to `1.1` (`jiff::Timestamp` types are incompatible across major versions).
- Upgraded internal dependencies:
  - `base64` from `0.22` to `0.23`
  - `sha2` from `0.10` to `0.11`
  - `md-5` from `0.10` to `0.11`
  - `rand` from `0.9` to `0.10` (adapted `src/microsoft/oauth.rs` from `rand::RngCore` to `rand::Rng`)
- Updated `Swatinem/rust-cache` pinned commit SHA in CI workflows.

## [1.0.0] - 2026-12-20

### Added

- **Unified Account & Secret Models**:
  - `Account` (`Offline`, `Microsoft`, `Yggdrasil`), `Profile`, `Skin`, and `SecretToken` (`"[REDACTED]"` in `Debug`, `ZeroizeOnDrop` in memory, `Serialize`/`Deserialize`).
  - Ergonomic `From` conversions into `Account`, `Account::profile()` / `Account::is_offline()`, and `MicrosoftAccount` expiration helpers (`is_expired`, `is_expired_at`, `expires_within`, `expires_within_at`).
  - Re-exported `jiff`, `uuid`, and feature-gated `reqwest` at the crate root.
- **Microsoft Authentication (`microsoft` feature)**:
  - OAuth2 Device Code Flow (`request_device_code`, `poll_device_code` with `authorization_pending`, `slow_down`, expiration guards, and drop cancellation).
  - OAuth2 Authorization Code + PKCE (`S256`) with constant-time CSRF state validation (`build_auth_code_challenge`, `exchange_auth_code`).
  - Silent OAuth2 refresh and full account renewal (`refresh_oauth_token`, `MicrosoftAuth::refresh_account`).
  - Four-hop Xbox Live (`XBL`, with `RpsTicketPrefix::Delegated` `d=` support), `XSTS` (with typed `XstsErrorCode` `XErr` mapping), Minecraft Services token exchange, optional ownership check, and profile/skin retrieval.
  - Optional local `127.0.0.1` callback server (`loopback-server` feature).
- **Yggdrasil / authlib-injector (`yggdrasil` feature)**:
  - ALI metadata discovery (`X-Authlib-Injector-API-Location` redirect resolution, loop/hop/size guards, and Base64 `prefetched` encoding).
  - Full `authenticate`, `refresh`, `validate`, and `signout` lifecycle with two-step multi-profile selection (`YggdrasilAuthOutcome`, `PendingProfileSelection`).
- **Offline Authentication (`offline` feature)**:
  - Pure synchronous Mojang-compatible `OfflinePlayer:<username>` UUIDv3 calculation with zero HTTP or async runtime dependencies.
- **Hardening & Quality**:
  - `#![forbid(unsafe_code)]`, Clippy `unwrap_used`/`expect_used`/`panic` denied, 1 MiB bounded HTTP response reads, `#[non_exhaustive]` on `AuthError`, `XstsErrorCode`, and `MicrosoftAuthStep`.
  - Cross-platform Verify CI (Windows, Linux, macOS, MSRV 1.88, feature matrix, and rustdoc `-D warnings`).
