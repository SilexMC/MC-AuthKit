//! Unified account, profile, and redacted token models.

use std::fmt;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A sensitive credential string whose [`fmt::Debug`] representation is redacted
/// and whose heap buffer is zeroized on drop.
///
/// ```
/// use mc_authkit::SecretToken;
///
/// let token = SecretToken::new("super-secret-value");
/// assert_eq!(format!("{token:?}"), "\"[REDACTED]\"");
/// assert_eq!(token.expose_secret(), "super-secret-value");
/// ```
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretToken(String);

impl SecretToken {
    /// Creates a new [`SecretToken`] from an owned string.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretToken {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretToken {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

/// Skin metadata associated with a Minecraft player profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skin {
    /// Skin texture identifier, if provided by the authentication service.
    pub id: Option<String>,
    /// Direct URL to the skin texture.
    pub url: String,
    /// Skin model variant (for example, `"CLASSIC"` or `"SLIM"`).
    pub variant: Option<String>,
}

/// Basic player profile identity returned by authentication services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Player UUID.
    pub id: Uuid,
    /// Player in-game username.
    pub name: String,
    /// Optional active skin metadata.
    pub skin: Option<Skin>,
}

/// Authenticated offline Minecraft account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineAccount {
    /// Player UUIDv3 computed from `OfflinePlayer:<username>`.
    pub uuid: Uuid,
    /// Player in-game username.
    pub username: String,
}

/// Authenticated Microsoft Minecraft account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicrosoftAccount {
    /// Minecraft player profile.
    pub profile: Profile,
    /// Minecraft services access token used to launch the game.
    pub access_token: SecretToken,
    /// Microsoft OAuth2 refresh token for silent renewal.
    pub refresh_token: Option<SecretToken>,
    /// Expiration timestamp of the Minecraft access token.
    pub expires_at: Timestamp,
    /// Xbox User ID (XUID), if returned during authentication.
    pub xuid: Option<String>,
}

impl MicrosoftAccount {
    /// Returns `true` if the Minecraft access token is expired at the current system time.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Timestamp::now())
    }

    /// Returns `true` if the Minecraft access token is expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }

    /// Returns `true` if the Minecraft access token is already expired or will expire
    /// within `duration` of the current system time.
    ///
    /// Useful for proactively renewing tokens before launching the game.
    #[must_use]
    pub fn expires_within(&self, duration: Duration) -> bool {
        self.expires_within_at(Timestamp::now(), duration)
    }

    /// Returns `true` if the Minecraft access token is already expired at `now` or will
    /// expire within `duration` after `now`.
    #[must_use]
    pub fn expires_within_at(&self, now: Timestamp, duration: Duration) -> bool {
        let Ok(signed_duration) = SignedDuration::try_from(duration) else {
            return true;
        };
        let Ok(cutoff) = now.checked_add(signed_duration) else {
            return true;
        };
        cutoff >= self.expires_at
    }
}

/// Authenticated Yggdrasil / authlib-injector account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YggdrasilAccount {
    /// Resolved canonical Yggdrasil API root URL.
    pub api_url: String,
    /// Selected player profile.
    pub profile: Profile,
    /// Yggdrasil access token.
    pub access_token: SecretToken,
    /// Client token bound to this session.
    pub client_token: String,
    /// Base64-encoded authlib-injector metadata payload (`prefetched`), if available.
    pub prefetched_metadata: Option<String>,
}

/// Unified representation of an authenticated Minecraft account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Account {
    /// Offline account (no network credentials).
    Offline(OfflineAccount),
    /// Official Microsoft account.
    Microsoft(MicrosoftAccount),
    /// Third-party Yggdrasil / authlib-injector account.
    Yggdrasil(YggdrasilAccount),
}

impl Account {
    /// Returns the player UUID for this account.
    #[must_use]
    pub fn uuid(&self) -> Uuid {
        match self {
            Self::Offline(account) => account.uuid,
            Self::Microsoft(account) => account.profile.id,
            Self::Yggdrasil(account) => account.profile.id,
        }
    }

    /// Returns the player in-game username for this account.
    #[must_use]
    pub fn username(&self) -> &str {
        match self {
            Self::Offline(account) => &account.username,
            Self::Microsoft(account) => &account.profile.name,
            Self::Yggdrasil(account) => &account.profile.name,
        }
    }

    /// Returns the player profile metadata if this account carries one.
    ///
    /// Offline accounts return `None`.
    #[must_use]
    pub fn profile(&self) -> Option<&Profile> {
        match self {
            Self::Offline(_) => None,
            Self::Microsoft(account) => Some(&account.profile),
            Self::Yggdrasil(account) => Some(&account.profile),
        }
    }

    /// Returns `true` if this is an [`Account::Offline`] account.
    #[must_use]
    pub fn is_offline(&self) -> bool {
        matches!(self, Self::Offline(_))
    }

    /// Returns the access token if this account carries one.
    ///
    /// Offline accounts return `None`.
    #[must_use]
    pub fn access_token(&self) -> Option<&SecretToken> {
        match self {
            Self::Offline(_) => None,
            Self::Microsoft(account) => Some(&account.access_token),
            Self::Yggdrasil(account) => Some(&account.access_token),
        }
    }
}

impl From<OfflineAccount> for Account {
    fn from(account: OfflineAccount) -> Self {
        Self::Offline(account)
    }
}

impl From<MicrosoftAccount> for Account {
    fn from(account: MicrosoftAccount) -> Self {
        Self::Microsoft(account)
    }
}

impl From<YggdrasilAccount> for Account {
    fn from(account: YggdrasilAccount) -> Self {
        Self::Yggdrasil(account)
    }
}
