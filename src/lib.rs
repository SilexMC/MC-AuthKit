//! Pure Rust Minecraft authentication library for desktop launchers.
//!
//! `mc-authkit` provides explicit, composable authentication flows for:
//! - Microsoft accounts (Device Code Flow, Authorization Code + PKCE, token refresh)
//! - Yggdrasil / authlib-injector servers (ALI discovery, multi-profile selection, `prefetched` metadata)
//! - Offline accounts (Mojang-compatible `OfflinePlayer:<username>` UUIDv3)
//!
//! The library performs no filesystem caching, spawns no browser processes, and
//! never creates hidden global HTTP clients.
//!
//! Building with `--no-default-features` compiles only the shared account and
//! error types ([`account`], [`error`]) with zero HTTP or async runtime dependencies.

#![forbid(unsafe_code)]

pub mod account;
pub mod error;

#[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
mod http;

#[cfg(feature = "microsoft")]
pub mod microsoft;

#[cfg(feature = "offline")]
pub mod offline;

#[cfg(feature = "yggdrasil")]
pub mod yggdrasil;

pub use account::{
    Account, MicrosoftAccount, OfflineAccount, Profile, SecretToken, Skin, YggdrasilAccount,
};
pub use error::{AuthError, Result, XstsErrorCode};
pub use jiff;
#[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
pub use reqwest;
pub use uuid;
