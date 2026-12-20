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
//! # Feature Flags
//!
//! | Feature | Default | Description |
//! | --- | --- | --- |
//! | `microsoft` | Yes | Microsoft OAuth2 (Device Code, Auth Code + PKCE, Refresh), Xbox Live, XSTS, and Minecraft Services flows |
//! | `yggdrasil` | Yes | Yggdrasil authentication and authlib-injector (ALI) metadata discovery |
//! | `offline` | Yes | Synchronous offline UUIDv3 account construction |
//! | `rustls-tls` | Yes | Enables `reqwest`'s `rustls-tls` backend |
//! | `native-tls` | No | Enables `reqwest`'s `native-tls` backend |
//! | `loopback-server` | No | Optional local `127.0.0.1` callback listener for Microsoft Auth Code + PKCE |
//!
//! Building with `--no-default-features` compiles only the shared account and
//! error types ([`account`], [`error`]) with zero HTTP or async runtime dependencies.
//!
//! # Quick Start
//!
//! ```
//! # #[cfg(feature = "offline")]
//! # fn main() -> mc_authkit::Result<()> {
//! use mc_authkit::{Account, offline};
//!
//! let account: Account = offline::authenticate("Steve")?.into();
//! assert!(account.is_offline());
//! assert_eq!(account.username(), "Steve");
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "offline"))]
//! # fn main() {}
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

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
