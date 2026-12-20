//! Layered error types for authentication protocols.

use thiserror::Error;

/// Convenience result alias for `mc-authkit` operations.
pub type Result<T> = std::result::Result<T, AuthError>;

/// Strongly typed Xbox Live XSTS (`XErr`) error codes.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum XstsErrorCode {
    /// `2148916233`: The Microsoft account does not have an Xbox Live profile.
    #[error("account does not have an Xbox Live profile (XErr 2148916233)")]
    NoXboxAccount,

    /// `2148916235`: Xbox Live is not available in the account's country or region.
    #[error("Xbox Live is unavailable in this region (XErr 2148916235)")]
    RegionUnavailable,

    /// `2148916236` / `2148916237`: Adult verification is required (for example, South Korea).
    #[error("adult verification is required on Xbox Live (XErr {code})")]
    AdultVerificationRequired {
        /// Raw Xbox Live `XErr` numeric code.
        code: u64,
    },

    /// `2148916238`: The account is a child account and must be added to a Microsoft Family group.
    #[error("child account requires Microsoft Family consent (XErr 2148916238)")]
    ChildAccountNeedsFamilyConsent,

    /// Any other unrecognized XSTS `XErr` code.
    #[error("Xbox XSTS error {code}: {message}")]
    Unknown {
        /// Raw Xbox Live `XErr` numeric code.
        code: u64,
        /// Service-provided error message, if present.
        message: String,
    },
}

impl XstsErrorCode {
    /// Maps a raw Xbox Live `XErr` numeric code and optional message into [`XstsErrorCode`].
    #[must_use]
    pub fn from_xerr(code: u64, message: impl Into<String>) -> Self {
        match code {
            2_148_916_233 => Self::NoXboxAccount,
            2_148_916_235 => Self::RegionUnavailable,
            2_148_916_236 | 2_148_916_237 => Self::AdultVerificationRequired { code },
            2_148_916_238 => Self::ChildAccountNeedsFamilyConsent,
            _ => Self::Unknown {
                code,
                message: message.into(),
            },
        }
    }
}

/// Top-level error type returned by `mc-authkit`.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum AuthError {
    /// Input validation failed before issuing a request.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// HTTP transport or request execution failure.
    #[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    /// URL parsing or construction failure.
    #[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
    #[error("invalid URL: {0}")]
    Url(#[from] url::ParseError),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Microsoft OAuth2 protocol error (including device code expiration or denial).
    #[cfg(feature = "microsoft")]
    #[error("Microsoft OAuth2 error ({error}): {description}")]
    OAuth2 {
        /// OAuth2 error code (for example, `expired_token`, `access_denied`).
        error: String,
        /// Human-readable OAuth2 error description.
        description: String,
    },

    /// Xbox Live XSTS authorization failure with typed `XErr` detail.
    #[cfg(feature = "microsoft")]
    #[error(transparent)]
    Xsts(#[from] XstsErrorCode),

    /// The authenticated Microsoft account does not own Minecraft: Java Edition or has no profile.
    #[cfg(feature = "microsoft")]
    #[error("account does not own Minecraft or has not created a game profile")]
    NoGameOwnership,

    /// CSRF state mismatch during Authorization Code + PKCE callback verification.
    #[cfg(feature = "microsoft")]
    #[error("OAuth2 state parameter mismatch")]
    CsrfStateMismatch,

    /// Remote Yggdrasil server returned an error response.
    #[cfg(feature = "yggdrasil")]
    #[error("Yggdrasil error ({error}): {message}")]
    Yggdrasil {
        /// Short Yggdrasil error identifier (for example, `ForbiddenOperationException`).
        error: String,
        /// Detailed error message from the Yggdrasil server.
        message: String,
    },

    /// Unexpected HTTP status code from a remote service.
    #[error("unexpected HTTP status {status}: {body}")]
    UnexpectedStatus {
        /// HTTP status code.
        status: u16,
        /// Response body snippet for diagnostics.
        body: String,
    },

    /// Local loopback callback server I/O failure.
    #[cfg(feature = "loopback-server")]
    #[error("loopback server I/O error: {0}")]
    LoopbackIo(#[from] std::io::Error),
}
