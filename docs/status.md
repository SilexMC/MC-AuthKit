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
| OAuth2 Device Code Flow (stage 1 & polling) | Scaffolded | Models in `src/microsoft/oauth.rs` |
| OAuth2 Auth Code + PKCE (URL builder & code exchange) | Scaffolded | Models in `src/microsoft/oauth.rs` |
| OAuth2 refresh token renewal | Scaffolded | Models in `src/microsoft/oauth.rs` |
| XBL & XSTS token exchange | Tested | `exchange_xbl` (`RpsTicketPrefix`) and `exchange_xsts` (HTTP 401 `XErr` parsing) verified with `wiremock` |
| Minecraft Services token, ownership check, profile/skin | Tested | `exchange_minecraft_token`, optional `check_ownership`, and `fetch_profile` (active skin + HTTP 404 -> `NoGameOwnership`) verified in `tests/microsoft.rs` |
| Multi-step orchestrator with progress callback | Tested | `MicrosoftAuth::complete_with_oauth_token` emits `MicrosoftAuthStep` milestones in order |
| Optional `loopback-server` callback listener | Scaffolded | Gated behind `loopback-server` in `src/microsoft/loopback.rs` |

## Yggdrasil / authlib-injector (`src/yggdrasil/`)

| Capability | Status | Notes |
| --- | --- | --- |
| `YggdrasilClient`, `YggdrasilAuthOutcome`, DTOs | Tested | Full wire DTOs and redacted `SecretToken` (`ZeroizeOnDrop`) in `src/yggdrasil/` |
| ALI metadata discovery & `X-Authlib-Injector-API-Location` redirect | Tested | Relative/absolute redirects, hop limit, loop & size guards in `src/yggdrasil/ali.rs` |
| Base64 `prefetched` metadata encoding | Tested | Raw JSON Base64 encoding verified in `src/yggdrasil/ali.rs` and `tests/yggdrasil.rs` |
| `authenticate` / `refresh` / `validate` / `signout` | Tested | Covered with `wiremock` and JSON fixtures in `tests/yggdrasil.rs` |
| Two-step multi-profile selection (`PendingProfileSelection`) | Tested | `PendingProfileSelection::select_profile` verified in `tests/yggdrasil.rs` |
