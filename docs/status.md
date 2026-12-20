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
| XBL & XSTS token exchange | Scaffolded | Models in `src/microsoft/xbox.rs` |
| Minecraft Services token, ownership check, profile/skin | Scaffolded | Models in `src/microsoft/minecraft.rs` |
| Multi-step orchestrator with progress callback | Scaffolded | Step enum in `src/microsoft/mod.rs` |
| Optional `loopback-server` callback listener | Scaffolded | Gated behind `loopback-server` in `src/microsoft/loopback.rs` |

## Yggdrasil / authlib-injector (`src/yggdrasil/`)

| Capability | Status | Notes |
| --- | --- | --- |
| `YggdrasilClient`, `YggdrasilAuthOutcome`, DTOs | Scaffolded | Models in `src/yggdrasil/` |
| ALI metadata discovery & `X-Authlib-Injector-API-Location` redirect | Scaffolded | `AliServerMetadata` in `src/yggdrasil/ali.rs` |
| Base64 `prefetched` metadata encoding | Scaffolded | `src/yggdrasil/ali.rs` |
| `authenticate` / `refresh` / `validate` / `signout` | Scaffolded | `src/yggdrasil/mod.rs` |
| Two-step multi-profile selection (`PendingProfileSelection`) | Scaffolded | `src/yggdrasil/mod.rs` |
