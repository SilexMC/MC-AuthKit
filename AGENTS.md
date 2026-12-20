# AGENTS.md

## Language Policy

- **User Communication**: Always converse with the user in Simplified Chinese.
- **Repository Artifacts**: Everything written to or associated with this repository MUST be in English. This includes source comments, doc comments (`///`, `//!`), identifiers, error messages, test names, commit messages, PR descriptions, README, and documentation.
- **Formatting Hygiene**: Never use emojis in code, comments, documentation, or commit messages.

## Project Overview

`mc-authkit` is a pure Rust Minecraft authentication library designed for desktop launchers (such as `SilexLauncher`), combining the protocol completeness of `MinecraftLaunch` (MIT) with the idiomatic Rust patterns of `azalea-auth` (MIT).

### Scope Boundaries

Keep the crate focused and composable:

| Dimension | In Scope | Out of Scope |
| --- | --- | --- |
| Core Protocols | Microsoft (Device Code + Auth Code PKCE + Refresh + typed XSTS errors), Yggdrasil / authlib-injector (ALI discovery, `prefetched` Base64, multi-profile selection), Offline UUIDv3 | Server join handshake (`sessionserver`) and chat signing certificates (`certs`) unless explicitly added later behind opt-in feature flags |
| Persistence | `Serialize` / `Deserialize` on `Account`, `Profile`, and token types | Built-in file caching or credential storage (delegate persistence and encryption such as OS Keyring to the caller) |
| Networking | Injectable `reqwest::Client` with caller-selectable TLS backend (`rustls-tls` / `native-tls`) | Hardcoded global singleton HTTP clients; offline-only builds must not pull `reqwest` or `tokio` |
| UI & Interaction | Explicit per-flow state machines, progress callbacks, cancellable futures, optional `loopback-server` feature | `println!`, opening a system browser, or blocking on stdin inside library code |

### Architecture & Module Layout

Do not force all authentication flows behind a single monolithic `Authenticator::login()` trait. Each flow has its own natural state machine, while results converge on unified `Account` types:

- `src/lib.rs`: Public re-exports and crate-level documentation.
- `src/account.rs`: Unified `Account` enum (`Microsoft`, `Yggdrasil`, `Offline`), `Profile`, and redacted `SecretToken` wrapper.
- `src/error.rs`: Layered `AuthError` (`thiserror`) and strongly typed `XstsErrorCode` mapping.
- `src/offline.rs`: Pure synchronous Mojang `OfflinePlayer:<name>` UUIDv3 computation.
- `src/microsoft/`:
  - `mod.rs`: `MicrosoftAuth` entry point and public re-exports.
  - `config.rs`: `MicrosoftAuthConfig` (caller-supplied Azure App `client_id`, `RpsTicketPrefix`, injectable `Endpoints`) and `MicrosoftAuthStep` progress events.
  - `oauth.rs`: Device Code Flow, Auth Code + PKCE challenge/exchange, and refresh token renewal.
  - `xbox.rs`: Xbox Live (`d=` prefix handling for custom Azure Apps) and XSTS token exchange with typed `XErr` parsing.
  - `minecraft.rs`: Minecraft services token exchange, game ownership check, and profile/skin retrieval.
  - `loopback.rs` (`#[cfg(feature = "loopback-server")]`): Optional local `127.0.0.1` callback listener for Auth Code PKCE.
- `src/yggdrasil/`:
  - `mod.rs`: `YggdrasilClient`, `authenticate` / `refresh` / `validate` / `signout`, and two-step profile selection (`YggdrasilAuthOutcome`).
  - `ali.rs`: authlib-injector ALI metadata discovery (`X-Authlib-Injector-API-Location` redirect handling) and Base64 `prefetched` metadata encoding.
  - `models.rs`: Internal Yggdrasil protocol request/response DTOs.

## Engineering Standards

- **Rust Safety & Lints**:
  - Enforce `#![forbid(unsafe_code)]` across the entire crate.
  - Never use `unwrap()`, `expect()`, or `panic!()` in library code; propagate structured `AuthError` values.
  - Document all public items (`missing_docs = "warn"`).
  - Keep modules focused and concise (target under 300 lines per file where practical).
- **Secret Hygiene**:
  - Never expose raw access tokens, refresh tokens, or passwords in `Debug` output or error strings. Wrap sensitive tokens with redacted `Debug` formatting (`"[REDACTED]"`).
  - Never hardcode a third-party or first-party OAuth `client_id` (such as Nintendo Switch). Require callers to pass their own Azure App `client_id`.
- **Protocol Testing**:
  - Exercise real HTTP request serialization, header handling, redirects, and error payloads via `wiremock` integration tests and JSON fixtures in `tests/fixtures/`.
  - Keep Microsoft service base URLs overridable via `Endpoints` so the full multi-step flow can be tested deterministically against `wiremock`.
- **Tooling & Governance**:
  - Do not weaken, disable, or bypass linter, formatter, or compiler rules without asking the user first.
- **Licensing & Attribution**:
  - Project license is MIT (`Copyright (c) 2026 SilexMC`).
  - Never copy source verbatim from reference repositories; re-implement cleanly in idiomatic Rust.
- **Living Documentation Governance (`docs/`)**:
  - Follow the rules and update triggers in `docs/README.md`.
  - Code is truth: whenever public APIs, protocol behavior, feature flags, or implementation coverage change, update the owning document under `docs/` (including `docs/status.md`) in the same commit.
  - Keep technical docs concise (target <= 100 lines per file), state-only (no date-stamped dev diaries), and strictly in English with zero emojis.

## Verification Commands

Run the relevant checks locally before completing code changes. Prefer quiet flags during iteration and run full checks before finishing:

- **Formatting**:
  - `cargo fmt --all -- --check`
- **Linting & Feature Matrix**:
  - `cargo clippy -q --all-targets --all-features -- -D warnings`
  - `cargo check -q --no-default-features --features offline`
- **Tests**:
  - `cargo test -q --all-features`
  - `cargo test -q --no-default-features --features offline`

## Git & CI Hygiene

- **Commit Messages**: Use Conventional Commits in English (for example, `feat(microsoft): ...`, `fix(yggdrasil): ...`, `docs: ...`, `chore: ...`).
- **Skipping CI on Trivial Commits**: For documentation-only or non-functional housekeeping commits, append `[skip ci]` when appropriate.
