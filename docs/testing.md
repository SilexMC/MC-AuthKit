# Testing Strategy

## Test Organization

- **Unit tests** (`src/**/*.rs`): Pure deterministic logic (UUIDv3 calculation, `RpsTicketPrefix` formatting, `XstsErrorCode` mapping, URL normalization).
- **API contract tests** (`tests/api_contracts.rs`): Compile-time `Send + Sync + 'static` bounds, `Send` future checks for multi-threaded executors, and `Account::from` conversions across feature gates.
- **Protocol integration tests** (`tests/microsoft.rs`, `tests/yggdrasil.rs`, `tests/offline.rs`): End-to-end HTTP flows verified against local `wiremock` servers.
- **Adversarial & boundary tests** (`tests/adversarial.rs`): Malformed/oversized responses, missing optional fields, ALI redirect loops, future cancellation & loopback port release, and secret redaction regressions.
- **Sanitized JSON fixtures** (`tests/fixtures/`): Representative success and error payloads for Microsoft OAuth2, XBL/XSTS, Minecraft Services, and Yggdrasil/ALI.

## Deterministic Microsoft Testing via `Endpoints`

Never add `#[cfg(test)]` branches inside HTTP client code. Instead, construct `MicrosoftAuthConfig` with an `Endpoints` instance whose URLs point at a `wiremock::MockServer::uri()`. This exercises real request headers, JSON serialization, `d=` ticket formatting, and error decoding.

## Fixture Hygiene

- Strip all real JWTs, refresh tokens, XUIDs, and personal UUIDs before committing any fixture.
- Use obviously synthetic placeholders (such as `"mock-access-token"` or `"00000000-0000-0000-0000-000000000000"`).

## Required Verification Matrix

Run before completing code changes:

```sh
cargo fmt --all -- --check
cargo clippy -q --all-targets --all-features -- -D warnings
cargo test -q --all-features
cargo test -q --no-default-features --features offline
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps
```
