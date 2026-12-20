//! Xbox Live (XBL) and Xbox Live Security Token Service (XSTS) exchange models.

use crate::account::SecretToken;

/// Token returned by Xbox Live user authentication (`user.auth.xboxlive.com`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XblToken {
    /// Xbox Live token value.
    pub token: SecretToken,
    /// User hash (`uhs`) required for downstream Minecraft authentication.
    pub user_hash: String,
}

/// Token returned by Xbox Live XSTS authorization (`xsts.auth.xboxlive.com`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XstsToken {
    /// XSTS token value.
    pub token: SecretToken,
    /// User hash (`uhs`) paired with the token.
    pub user_hash: String,
    /// Optional Xbox User ID (XUID).
    pub xuid: Option<String>,
}
