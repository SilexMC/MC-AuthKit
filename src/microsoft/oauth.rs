//! Microsoft OAuth2 flows (Device Code, Authorization Code + PKCE, and token refresh).

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::time::{Instant, sleep};
use url::Url;

use crate::account::SecretToken;
use crate::error::{AuthError, Result};
use crate::http::{MAX_RESPONSE_BODY_BYTES, read_bounded_text};
use crate::microsoft::truncate_error_body;

const GRANT_TYPE_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const GRANT_TYPE_AUTHORIZATION_CODE: &str = "authorization_code";
const GRANT_TYPE_REFRESH_TOKEN: &str = "refresh_token";
const DEFAULT_DEVICE_CODE_INTERVAL_SECS: u64 = 5;
const SLOW_DOWN_INCREMENT_SECS: u64 = 5;
const FALLBACK_MAX_DEVICE_CODE_LIFETIME_SECS: u64 = 86_400;
const PKCE_VERIFIER_RANDOM_BYTES: usize = 32;
const CSRF_STATE_RANDOM_BYTES: usize = 24;

/// Device code prompt returned in stage 1 of the OAuth2 Device Code Flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodePrompt {
    /// Short user-facing code to enter on the verification page.
    pub user_code: String,
    /// Verification URL presented to the user.
    pub verification_uri: String,
    /// Opaque device code used for polling stage 2.
    pub device_code: SecretToken,
    /// Lifetime of the device code in seconds.
    pub expires_in: u64,
    /// Minimum polling interval in seconds.
    pub interval: u64,
    /// Optional human-readable prompt message from Microsoft.
    pub message: Option<String>,
}

/// PKCE challenge state generated in stage 1 of the Authorization Code Flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCodeChallenge {
    /// Authorization URL to open in a browser.
    pub authorize_url: String,
    /// Redirect URI bound to this authorization request (reused during stage 2 exchange).
    pub redirect_uri: String,
    /// PKCE code verifier held until stage 2 token exchange.
    pub pkce_verifier: SecretToken,
    /// CSRF state token to validate against the callback query parameter.
    pub csrf_state: String,
}

/// Microsoft OAuth2 token bundle returned by Device Code, Auth Code, or refresh flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicrosoftOAuthToken {
    /// Microsoft OAuth2 access token.
    pub access_token: SecretToken,
    /// Microsoft OAuth2 refresh token, if `offline_access` was granted.
    pub refresh_token: Option<SecretToken>,
    /// Token lifetime in seconds.
    pub expires_in: u64,
}

#[derive(Deserialize)]
struct DeviceCodeResponse {
    user_code: String,
    verification_uri: String,
    device_code: SecretToken,
    expires_in: u64,
    #[serde(default = "default_poll_interval")]
    interval: u64,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: SecretToken,
    #[serde(default)]
    refresh_token: Option<SecretToken>,
    expires_in: u64,
}

#[derive(Deserialize)]
struct OAuthErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

fn default_poll_interval() -> u64 {
    DEFAULT_DEVICE_CODE_INTERVAL_SECS
}

/// Stage 1 of the OAuth2 Device Code Flow: requests a user code and verification URI.
pub async fn request_device_code(
    client: &reqwest::Client,
    device_code_url: &str,
    client_id: &str,
    scope: &str,
) -> Result<DeviceCodePrompt> {
    require_non_empty(client_id, "Azure App client_id")?;
    require_non_empty(scope, "OAuth2 scope")?;

    let mut response = client
        .post(device_code_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[("client_id", client_id), ("scope", scope)])
        .send()
        .await?;

    let status = response.status();
    let body = read_bounded_text(
        &mut response,
        MAX_RESPONSE_BODY_BYTES,
        "Microsoft device code response",
    )
    .await?;
    if !status.is_success() {
        return Err(parse_oauth_or_status_error(status, &body));
    }

    let parsed: DeviceCodeResponse = serde_json::from_str(&body)?;
    Ok(DeviceCodePrompt {
        user_code: parsed.user_code,
        verification_uri: parsed.verification_uri,
        device_code: parsed.device_code,
        expires_in: parsed.expires_in,
        interval: parsed.interval,
        message: parsed.message,
    })
}

/// Stage 2 of the OAuth2 Device Code Flow: polls the token endpoint until authorization completes.
///
/// Handles `authorization_pending` (continue polling), `slow_down` (increases the polling
/// interval by 5 seconds per RFC 8628), and terminal OAuth2 errors such as `expired_token`
/// and `access_denied`. Dropping the returned future cancels polling cleanly.
pub async fn poll_device_code(
    client: &reqwest::Client,
    token_url: &str,
    client_id: &str,
    prompt: &DeviceCodePrompt,
) -> Result<MicrosoftOAuthToken> {
    require_non_empty(client_id, "Azure App client_id")?;
    require_non_empty(prompt.device_code.expose_secret(), "OAuth2 device_code")?;

    let now = Instant::now();
    let deadline = now
        .checked_add(Duration::from_secs(prompt.expires_in))
        .unwrap_or_else(|| now + Duration::from_secs(FALLBACK_MAX_DEVICE_CODE_LIFETIME_SECS));
    let mut interval = Duration::from_secs(prompt.interval);

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AuthError::OAuth2 {
                error: "expired_token".to_owned(),
                description: "device code expired before authorization completed".to_owned(),
            });
        }

        if interval >= remaining {
            sleep(remaining).await;
            return Err(AuthError::OAuth2 {
                error: "expired_token".to_owned(),
                description: "device code expired before authorization completed".to_owned(),
            });
        }

        if !interval.is_zero() {
            sleep(interval).await;
        }

        let mut response = client
            .post(token_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&[
                ("grant_type", GRANT_TYPE_DEVICE_CODE),
                ("client_id", client_id),
                ("device_code", prompt.device_code.expose_secret()),
            ])
            .send()
            .await?;

        let status = response.status();
        let body = read_bounded_text(
            &mut response,
            MAX_RESPONSE_BODY_BYTES,
            "Microsoft device code poll response",
        )
        .await?;
        if status.is_success() {
            return parse_token_response(&body);
        }

        if let Ok(oauth_err) = serde_json::from_str::<OAuthErrorResponse>(&body) {
            match oauth_err.error.as_str() {
                "authorization_pending" => continue,
                "slow_down" => {
                    interval =
                        interval.saturating_add(Duration::from_secs(SLOW_DOWN_INCREMENT_SECS));
                    continue;
                }
                _ => {
                    return Err(AuthError::OAuth2 {
                        error: oauth_err.error,
                        description: oauth_err.error_description.unwrap_or_default(),
                    });
                }
            }
        }

        return Err(AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: truncate_error_body(&body),
        });
    }
}

/// Stage 1 of the OAuth2 Authorization Code + PKCE Flow (`S256`).
///
/// Generates a cryptographically random PKCE verifier, derives the `S256` code challenge,
/// creates a random CSRF `state` token, and builds the browser authorization URL without
/// performing any network or browser side effects.
pub fn build_auth_code_challenge(
    authorize_url: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
) -> Result<AuthCodeChallenge> {
    require_non_empty(client_id, "Azure App client_id")?;
    require_non_empty(redirect_uri, "OAuth2 redirect_uri")?;
    require_non_empty(scope, "OAuth2 scope")?;

    let pkce_verifier = generate_random_base64url(PKCE_VERIFIER_RANDOM_BYTES);
    let csrf_state = generate_random_base64url(CSRF_STATE_RANDOM_BYTES);
    let code_challenge = compute_s256_challenge(&pkce_verifier);

    let mut url = Url::parse(authorize_url)?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_mode", "query")
        .append_pair("scope", scope)
        .append_pair("state", &csrf_state)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");

    Ok(AuthCodeChallenge {
        authorize_url: url.into(),
        redirect_uri: redirect_uri.to_owned(),
        pkce_verifier: SecretToken::new(pkce_verifier),
        csrf_state,
    })
}

/// Stage 2 of the OAuth2 Authorization Code + PKCE Flow.
///
/// Verifies `returned_state` against `challenge.csrf_state` (returning
/// [`AuthError::CsrfStateMismatch`] before making any network request if they differ),
/// then exchanges the authorization `code` and PKCE verifier for a [`MicrosoftOAuthToken`].
pub async fn exchange_auth_code(
    client: &reqwest::Client,
    token_url: &str,
    client_id: &str,
    scope: &str,
    challenge: &AuthCodeChallenge,
    code: &str,
    returned_state: &str,
) -> Result<MicrosoftOAuthToken> {
    if !constant_time_eq(challenge.csrf_state.as_bytes(), returned_state.as_bytes()) {
        return Err(AuthError::CsrfStateMismatch);
    }

    require_non_empty(client_id, "Azure App client_id")?;
    require_non_empty(&challenge.redirect_uri, "OAuth2 redirect_uri")?;
    require_non_empty(scope, "OAuth2 scope")?;
    require_non_empty(code, "OAuth2 authorization code")?;
    require_non_empty(
        challenge.pkce_verifier.expose_secret(),
        "PKCE code_verifier",
    )?;

    let mut response = client
        .post(token_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
            ("client_id", client_id),
            ("grant_type", GRANT_TYPE_AUTHORIZATION_CODE),
            ("code", code),
            ("redirect_uri", challenge.redirect_uri.as_str()),
            ("code_verifier", challenge.pkce_verifier.expose_secret()),
            ("scope", scope),
        ])
        .send()
        .await?;

    let status = response.status();
    let body = read_bounded_text(
        &mut response,
        MAX_RESPONSE_BODY_BYTES,
        "Microsoft OAuth2 token response",
    )
    .await?;
    if !status.is_success() {
        return Err(parse_oauth_or_status_error(status, &body));
    }

    parse_token_response(&body)
}

/// Exchanges a Microsoft OAuth2 refresh token for a fresh [`MicrosoftOAuthToken`].
pub async fn refresh_oauth_token(
    client: &reqwest::Client,
    token_url: &str,
    client_id: &str,
    scope: &str,
    refresh_token: &SecretToken,
) -> Result<MicrosoftOAuthToken> {
    require_non_empty(client_id, "Azure App client_id")?;
    require_non_empty(scope, "OAuth2 scope")?;
    require_non_empty(refresh_token.expose_secret(), "OAuth2 refresh_token")?;

    let mut response = client
        .post(token_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
            ("client_id", client_id),
            ("grant_type", GRANT_TYPE_REFRESH_TOKEN),
            ("refresh_token", refresh_token.expose_secret()),
            ("scope", scope),
        ])
        .send()
        .await?;

    let status = response.status();
    let body = read_bounded_text(
        &mut response,
        MAX_RESPONSE_BODY_BYTES,
        "Microsoft OAuth2 refresh response",
    )
    .await?;
    if !status.is_success() {
        return Err(parse_oauth_or_status_error(status, &body));
    }

    parse_token_response(&body)
}

fn require_non_empty(value: &str, field_name: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(AuthError::InvalidInput(format!(
            "{field_name} must not be empty"
        )));
    }
    Ok(())
}

fn generate_random_base64url(byte_len: usize) -> String {
    let mut bytes = vec![0_u8; byte_len];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn compute_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn parse_token_response(body: &str) -> Result<MicrosoftOAuthToken> {
    let parsed: OAuthTokenResponse = serde_json::from_str(body)?;
    Ok(MicrosoftOAuthToken {
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token,
        expires_in: parsed.expires_in,
    })
}

fn parse_oauth_or_status_error(status: reqwest::StatusCode, body: &str) -> AuthError {
    if let Ok(oauth_err) = serde_json::from_str::<OAuthErrorResponse>(body) {
        return AuthError::OAuth2 {
            error: oauth_err.error,
            description: oauth_err.error_description.unwrap_or_default(),
        };
    }

    AuthError::UnexpectedStatus {
        status: status.as_u16(),
        body: truncate_error_body(body),
    }
}
