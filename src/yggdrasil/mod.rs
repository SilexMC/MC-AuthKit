//! Yggdrasil and authlib-injector (ALI) authentication client.

pub mod ali;
pub mod models;

use crate::account::{Profile, SecretToken, YggdrasilAccount};

/// Result of a Yggdrasil `authenticate` call.
///
/// Servers with multiple profiles per account may return [`Self::NeedsProfileSelection`],
/// allowing the caller to present a profile picker before finalizing the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YggdrasilAuthOutcome {
    /// Authentication succeeded with a bound game profile.
    Authenticated(YggdrasilAccount),
    /// Authentication succeeded, but the user must select one of the available profiles.
    NeedsProfileSelection(PendingProfileSelection),
}

/// Intermediate Yggdrasil session waiting for the user to choose a game profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingProfileSelection {
    /// Resolved canonical Yggdrasil API root URL.
    pub api_url: String,
    /// Temporary access token issued by `/authserver/authenticate`.
    pub access_token: SecretToken,
    /// Client token bound to this session.
    pub client_token: String,
    /// Profiles eligible for selection via `/authserver/refresh`.
    pub available_profiles: Vec<Profile>,
    /// Base64-encoded authlib-injector metadata payload (`prefetched`), if discovered.
    pub prefetched_metadata: Option<String>,
}

/// Client for Yggdrasil and authlib-injector authentication servers.
#[derive(Debug, Clone)]
pub struct YggdrasilClient {
    client: reqwest::Client,
    api_url: String,
}

impl YggdrasilClient {
    /// Creates a new [`YggdrasilClient`] targeting the given canonical Yggdrasil API root URL.
    #[must_use]
    pub fn new(client: reqwest::Client, api_url: impl Into<String>) -> Self {
        Self {
            client,
            api_url: api_url.into(),
        }
    }

    /// Returns a reference to the injected [`reqwest::Client`].
    #[must_use]
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Returns the canonical Yggdrasil API root URL.
    #[must_use]
    pub fn api_url(&self) -> &str {
        &self.api_url
    }
}
