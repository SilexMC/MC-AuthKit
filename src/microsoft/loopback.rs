//! Optional local `127.0.0.1` loopback callback server for Authorization Code + PKCE.

/// Parsed authorization callback parameters received by the loopback listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackCallback {
    /// OAuth2 authorization code returned by Microsoft.
    pub code: String,
    /// CSRF state echoed back by Microsoft.
    pub state: String,
}
