//! Minecraft Services token exchange, ownership verification, and profile retrieval.

use jiff::{SignedDuration, Timestamp};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::account::{Profile, SecretToken, Skin};
use crate::error::{AuthError, Result};
use crate::http::{MAX_RESPONSE_BODY_BYTES, read_bounded_text};
use crate::microsoft::truncate_error_body;
use crate::microsoft::xbox::XstsToken;

const LOGIN_WITH_XBOX_PATH: &str = "/authentication/login_with_xbox";
const ENTITLEMENTS_PATH: &str = "/entitlements/mcstore";
const PROFILE_PATH: &str = "/minecraft/profile";

/// Minecraft Services access token exchanged from an XSTS token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinecraftAccessToken {
    /// Bearer access token used for Minecraft profile APIs and game launch.
    pub access_token: SecretToken,
    /// Expiration timestamp of the access token.
    pub expires_at: Timestamp,
}

#[derive(Serialize)]
struct MinecraftLoginRequest {
    #[serde(rename = "identityToken")]
    identity_token: String,
}

#[derive(Deserialize)]
struct MinecraftLoginResponse {
    access_token: SecretToken,
    expires_in: u64,
}

#[derive(Deserialize)]
struct EntitlementsResponse {
    #[serde(default)]
    items: Vec<EntitlementItem>,
}

#[derive(Deserialize)]
struct EntitlementItem {
    #[serde(default)]
    #[allow(dead_code)]
    name: String,
}

#[derive(Deserialize)]
struct MinecraftProfileResponse {
    id: String,
    name: String,
    #[serde(default)]
    skins: Vec<MinecraftSkinResponse>,
}

#[derive(Deserialize)]
struct MinecraftSkinResponse {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    state: Option<String>,
    url: String,
    #[serde(default)]
    variant: Option<String>,
}

/// Exchanges an Xbox Live `XSTS` token for a Minecraft Services access token.
///
/// Sends `POST {minecraft_services_base_url}/authentication/login_with_xbox` with
/// `identityToken = "XBL3.0 x={uhs};{xsts_token}"`.
pub async fn exchange_minecraft_token(
    client: &reqwest::Client,
    minecraft_services_base_url: &str,
    xsts_token: &XstsToken,
) -> Result<MinecraftAccessToken> {
    if xsts_token.user_hash.trim().is_empty() {
        return Err(AuthError::InvalidInput(
            "XSTS user hash (uhs) must not be empty".to_owned(),
        ));
    }
    if xsts_token.token.expose_secret().trim().is_empty() {
        return Err(AuthError::InvalidInput(
            "XSTS token must not be empty".to_owned(),
        ));
    }

    let url = join_service_path(minecraft_services_base_url, LOGIN_WITH_XBOX_PATH)?;
    let payload = MinecraftLoginRequest {
        identity_token: format!(
            "XBL3.0 x={};{}",
            xsts_token.user_hash,
            xsts_token.token.expose_secret()
        ),
    };

    let mut response = client
        .post(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&payload)
        .send()
        .await?;

    let status = response.status();
    let body = read_bounded_text(
        &mut response,
        MAX_RESPONSE_BODY_BYTES,
        "Minecraft login response",
    )
    .await?;
    if !status.is_success() {
        return Err(AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: truncate_error_body(&body),
        });
    }

    let parsed: MinecraftLoginResponse = serde_json::from_str(&body)?;
    let lifetime_secs = i64::try_from(parsed.expires_in).unwrap_or(i64::MAX);
    let expires_at = Timestamp::now()
        .checked_add(SignedDuration::from_secs(lifetime_secs))
        .unwrap_or(Timestamp::MAX);

    Ok(MinecraftAccessToken {
        access_token: parsed.access_token,
        expires_at,
    })
}

/// Checks whether the authenticated account holds Minecraft entitlements via
/// `GET {minecraft_services_base_url}/entitlements/mcstore`.
///
/// Note that this check is optional in the high-level flow because Xbox Game Pass
/// accounts may return an empty entitlement list while still having a valid
/// Minecraft profile.
pub async fn check_ownership(
    client: &reqwest::Client,
    minecraft_services_base_url: &str,
    minecraft_access_token: &SecretToken,
) -> Result<bool> {
    validate_mc_token(minecraft_access_token)?;

    let url = join_service_path(minecraft_services_base_url, ENTITLEMENTS_PATH)?;
    let mut response = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .bearer_auth(minecraft_access_token.expose_secret())
        .send()
        .await?;

    let status = response.status();
    let body = read_bounded_text(
        &mut response,
        MAX_RESPONSE_BODY_BYTES,
        "Minecraft entitlements response",
    )
    .await?;
    if !status.is_success() {
        return Err(AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: truncate_error_body(&body),
        });
    }

    let parsed: EntitlementsResponse = serde_json::from_str(&body)?;
    Ok(!parsed.items.is_empty())
}

/// Fetches the authenticated player's Minecraft profile and active skin metadata via
/// `GET {minecraft_services_base_url}/minecraft/profile`.
///
/// Maps HTTP `404 Not Found` to [`AuthError::NoGameOwnership`].
pub async fn fetch_profile(
    client: &reqwest::Client,
    minecraft_services_base_url: &str,
    minecraft_access_token: &SecretToken,
) -> Result<Profile> {
    validate_mc_token(minecraft_access_token)?;

    let url = join_service_path(minecraft_services_base_url, PROFILE_PATH)?;
    let mut response = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .bearer_auth(minecraft_access_token.expose_secret())
        .send()
        .await?;

    let status = response.status();
    let body = read_bounded_text(
        &mut response,
        MAX_RESPONSE_BODY_BYTES,
        "Minecraft profile response",
    )
    .await?;

    if status == StatusCode::NOT_FOUND {
        return Err(AuthError::NoGameOwnership);
    }

    if !status.is_success() {
        return Err(AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: truncate_error_body(&body),
        });
    }

    let parsed: MinecraftProfileResponse = serde_json::from_str(&body)?;
    let id = Uuid::parse_str(&parsed.id).map_err(|err| {
        AuthError::InvalidInput(format!("invalid player UUID in Minecraft profile: {err}"))
    })?;
    let skin = select_active_skin(parsed.skins);

    Ok(Profile {
        id,
        name: parsed.name,
        skin,
    })
}

fn validate_mc_token(token: &SecretToken) -> Result<()> {
    if token.expose_secret().trim().is_empty() {
        return Err(AuthError::InvalidInput(
            "Minecraft access token must not be empty".to_owned(),
        ));
    }
    Ok(())
}

fn join_service_path(base_url: &str, path: &str) -> Result<String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(AuthError::InvalidInput(
            "Minecraft Services base URL must not be empty".to_owned(),
        ));
    }
    Ok(format!("{trimmed}{path}"))
}

fn select_active_skin(skins: Vec<MinecraftSkinResponse>) -> Option<Skin> {
    let chosen = skins
        .iter()
        .position(|skin| {
            skin.state
                .as_deref()
                .is_some_and(|state| state.eq_ignore_ascii_case("ACTIVE"))
        })
        .or_else(|| (!skins.is_empty()).then_some(0))?;

    let skin = skins.into_iter().nth(chosen)?;
    Some(Skin {
        id: skin.id,
        url: skin.url,
        variant: skin.variant,
    })
}
