# Implementation Status

Living tracker for `mc-authkit` capabilities. Update this table in the same commit whenever a capability transitions state.

Legend: `Scaffolded` (types/contracts defined) | `Implemented` (runtime logic complete) | `Tested` (verified with `wiremock` or unit tests).

## Offline (`src/offline.rs`)

| Capability | Status | Notes |
| --- | --- | --- |
| `OfflinePlayer:<username>` UUIDv3 | Tested | Verified against Mojang reference vector (`Steve`) |
| Input validation & `Account` JSON roundtrip | Tested | Covered in `src/offline.rs` and `tests/offline.rs` |

## Microsoft (`src/microsoft/`)

| Capability | Status | Notes |
| --- | --- | --- |
| Config, `RpsTicketPrefix`, `Endpoints`, `MicrosoftAuthStep` | Tested | Types and prefix formatting verified in `tests/microsoft.rs` |
| `XstsErrorCode` (`XErr`) mapping | Tested | `2148916233`, `2148916235`, `2148916236/237`, `2148916238` |
| OAuth2 Device Code Flow (stage 1 & polling) | Tested | `request_device_code` and `poll_device_code` (`authorization_pending`, `slow_down`, `expired_token`, `access_denied`, overflow guards, drop cancellation) verified with `wiremock` |
| OAuth2 Auth Code + PKCE (URL builder & code exchange) | Tested | `build_auth_code_challenge` (`S256`) and `exchange_auth_code` (`CsrfStateMismatch` guard) verified with `wiremock` |
| OAuth2 refresh token renewal | Tested | `refresh_oauth_token` and `MicrosoftAuth::refresh_account` (including refresh token retention) verified with `wiremock` |
| XBL & XSTS token exchange | Tested | `exchange_xbl` (`RpsTicketPrefix`) and `exchange_xsts` (HTTP 401 `XErr` parsing) verified with `wiremock` |
| Minecraft Services token, ownership check, profile/skin | Tested | `exchange_minecraft_token`, optional `check_ownership`, and `fetch_profile` (active skin + HTTP 404 -> `NoGameOwnership`) verified in `tests/microsoft.rs` |
| Multi-step orchestrator with progress callback | Tested | `MicrosoftAuth::complete_with_oauth_token` and `refresh_account` emit `MicrosoftAuthStep` milestones in order |
| Optional `loopback-server` callback listener | Tested | `LoopbackServer` (`127.0.0.1`, timeout, `/favicon.ico` ignore, abrupt-socket resilience, OAuth error handling, drop/timeout port release) verified in `tests/microsoft.rs` and `tests/adversarial.rs` |

## Yggdrasil / authlib-injector (`src/yggdrasil/`)

| Capability | Status | Notes |
| --- | --- | --- |
| `YggdrasilClient`, `YggdrasilAuthOutcome`, internal wire DTOs | Tested | Internal wire DTOs and redacted `SecretToken` (`ZeroizeOnDrop`) in `src/yggdrasil/` |
| ALI metadata discovery & `X-Authlib-Injector-API-Location` redirect | Tested | Relative/absolute redirects, hop limit, loop & size guards in `src/yggdrasil/ali.rs` |
| Base64 `prefetched` metadata encoding | Tested | Raw JSON Base64 encoding verified in `src/yggdrasil/ali.rs` and `tests/yggdrasil.rs` |
| `authenticate` / `refresh` / `validate` / `signout` | Tested | Covered with `wiremock` and JSON fixtures in `tests/yggdrasil.rs` |
| Two-step multi-profile selection (`PendingProfileSelection`) | Tested | `PendingProfileSelection::select_profile` verified in `tests/yggdrasil.rs` |

## Hardening & Adversarial Coverage (`tests/adversarial.rs`)

| Capability | Status | Notes |
| --- | --- | --- |
| Malformed / non-JSON / oversized HTTP responses | Tested | 1 MiB bounded body reads across Microsoft and Yggdrasil; HTML 502, empty 500, empty/truncated 200 JSON |
| Missing/empty optional fields & extreme timers | Tested | Empty `skins`, missing `refresh_token`, unknown `XErr`, empty `availableProfiles`, `u64::MAX` polling bounds |
| ALI redirect loops, hop limits & bad schemes | Tested | `A -> B -> A`, self-redirect HTML, `> MAX_ALI_REDIRECTS`, non-HTTP(S) schemes |
| Cancellation, port release & secret redaction | Tested | `poll_device_code` abort, `LoopbackServer` drop/timeout rebind, full `SecretToken` & `AuthError` redaction sweep |
