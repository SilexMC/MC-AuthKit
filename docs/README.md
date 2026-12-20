# MC-AuthKit Documentation Index

Developer documentation for `mc-authkit`. For project overview and feature flags, see [README.md](../README.md); for repository engineering rules and verification commands, see [AGENTS.md](../AGENTS.md).

## Documentation Map

| Document | Scope | Update Trigger |
| --- | --- | --- |
| [architecture.md](architecture.md) | Crate boundaries, module layout, feature matrix, runtime & secret invariants | Module additions/removals, feature flag changes, public API shape changes |
| [status.md](status.md) | Living implementation and test-coverage tracker | Implementing, modifying, or testing any authentication flow |
| [protocols/microsoft.md](protocols/microsoft.md) | Microsoft OAuth2 (Device Code, Auth Code + PKCE, Refresh), XBL, XSTS, Minecraft Services | Changes under `src/microsoft/` or `XstsErrorCode` |
| [protocols/yggdrasil.md](protocols/yggdrasil.md) | Yggdrasil endpoints, authlib-injector (ALI) discovery, `prefetched` Base64, profile selection | Changes under `src/yggdrasil/` |
| [protocols/offline.md](protocols/offline.md) | Offline `OfflinePlayer:<username>` UUIDv3 specification | Changes in `src/offline.rs` |
| [testing.md](testing.md) | `wiremock` integration testing, `Endpoints` overrides, fixture hygiene, feature matrix | Changes under `tests/` or verification workflow |
| [pitfalls.md](pitfalls.md) | Known protocol edge cases and Rust/GPUI integration traps | Discovering or resolving a non-obvious protocol or runtime pitfall |

## Reading Paths

- **New contributor / AI session**: [AGENTS.md](../AGENTS.md) -> [architecture.md](architecture.md) -> [status.md](status.md) -> target protocol spec.
- **Implementing Microsoft auth**: [protocols/microsoft.md](protocols/microsoft.md) -> [pitfalls.md](pitfalls.md) -> [testing.md](testing.md).
- **Implementing Yggdrasil / ALI**: [protocols/yggdrasil.md](protocols/yggdrasil.md) -> [pitfalls.md](pitfalls.md) -> [testing.md](testing.md).
- **Integrating into a launcher (such as `SilexLauncher`)**: [architecture.md](architecture.md) -> [pitfalls.md](pitfalls.md).

## Documentation Specification (Living Docs Rules)

1. **Code is Truth**: Every document must reflect the current codebase. When behavior, types, or feature flags change, update the mapped document in the same commit.
2. **State Only, No Dev Diaries**: Document current architecture, invariants, and contracts. Do not add date stamps, milestone logs, or narrative changelogs inside technical docs (track progress only in [status.md](status.md)).
3. **English Only, Zero Emojis**: All documents under `docs/` must be written in clear technical English with no emojis.
4. **Context-Friendly Length**: Keep each document focused and concise (target <= 100 lines per file; split by protocol or concern rather than growing monoliths).
5. **Single Source per Fact**: Do not duplicate tables or rules across multiple docs; link to the owning document instead.
6. **Sanitized Examples Only**: Never place real tokens, credentials, client secrets, or personal UUIDs in docs or fixtures.
