//! Xbox Live (XBL) and Xbox Live Security Token Service (XSTS) exchange flows.

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use crate::account::SecretToken;
use crate::error::{AuthError, Result, XstsErrorCode};
use crate::http::{MAX_RESPONSE_BODY_BYTES, read_bounded_text};
use crate::microsoft::{RpsTicketPrefix, truncate_error_body};

const XBL_AUTH_METHOD: &str = "RPS";
const XBL_SITE_NAME: &str = "user.auth.xboxlive.com";
const XBL_RELYING_PARTY: &str = "http://auth.xboxlive.com";
const MINECRAFT_RELYING_PARTY: &str = "rp://api.minecraftservices.com/";
const TOKEN_TYPE_JWT: &str = "JWT";
const XSTS_SANDBOX_ID: &str = "RETAIL";
const XBL_CONTRACT_VERSION_HEADER: &str = "x-xbl-contract-version";
const XBL_CONTRACT_VERSION: &str = "1";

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

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct XblAuthRequest {
    properties: XblAuthProperties,
    relying_party: &'static str,
    token_type: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct XblAuthProperties {
    auth_method: &'static str,
    site_name: &'static str,
    rps_ticket: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct XstsAuthRequest<'a> {
    properties: XstsAuthProperties<'a>,
    relying_party: &'static str,
    token_type: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct XstsAuthProperties<'a> {
    sandbox_id: &'static str,
    user_tokens: [&'a str; 1],
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct XboxAuthResponse {
    token: SecretToken,
    display_claims: XboxDisplayClaims,
}

#[derive(Deserialize)]
struct XboxDisplayClaims {
    #[serde(default)]
    xui: Vec<XboxXuiClaim>,
}

#[derive(Deserialize)]
struct XboxXuiClaim {
    uhs: String,
    #[serde(default)]
    xid: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct XstsErrorResponse {
    #[serde(rename = "XErr")]
    x_err: u64,
    #[serde(default)]
    message: Option<String>,
}

/// Exchanges a Microsoft OAuth2 access token for an Xbox Live (`XBL`) user token.
///
/// The `rps_ticket_prefix` controls whether `Properties.RpsTicket` is prefixed
/// with `d=` (`RpsTicketPrefix::Delegated`, required for custom Azure App registrations)
/// or sent raw (`RpsTicketPrefix::None`).
pub async fn exchange_xbl(
    client: &reqwest::Client,
    xbl_auth_url: &str,
    ms_access_token: &SecretToken,
    rps_ticket_prefix: RpsTicketPrefix,
) -> Result<XblToken> {
    if ms_access_token.expose_secret().trim().is_empty() {
        return Err(AuthError::InvalidInput(
            "Microsoft OAuth2 access token must not be empty".to_owned(),
        ));
    }

    let payload = XblAuthRequest {
        properties: XblAuthProperties {
            auth_method: XBL_AUTH_METHOD,
            site_name: XBL_SITE_NAME,
            rps_ticket: rps_ticket_prefix.format_ticket(ms_access_token.expose_secret()),
        },
        relying_party: XBL_RELYING_PARTY,
        token_type: TOKEN_TYPE_JWT,
    };

    let mut response = client
        .post(xbl_auth_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(XBL_CONTRACT_VERSION_HEADER, XBL_CONTRACT_VERSION)
        .json(&payload)
        .send()
        .await?;

    let status = response.status();
    let body =
        read_bounded_text(&mut response, MAX_RESPONSE_BODY_BYTES, "Xbox Live response").await?;
    if !status.is_success() {
        return Err(AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: truncate_error_body(&body),
        });
    }

    let parsed: XboxAuthResponse = serde_json::from_str(&body)?;
    let claim = extract_primary_xui(status, parsed.display_claims)?;

    Ok(XblToken {
        token: parsed.token,
        user_hash: claim.uhs,
    })
}

/// Exchanges an Xbox Live (`XBL`) token for a Minecraft-scoped `XSTS` token.
///
/// On HTTP `401 Unauthorized`, attempts to parse the numeric `XErr` payload into
/// a strongly typed [`AuthError::Xsts`] ([`XstsErrorCode`]) before falling back
/// to [`AuthError::UnexpectedStatus`].
pub async fn exchange_xsts(
    client: &reqwest::Client,
    xsts_auth_url: &str,
    xbl_token: &XblToken,
) -> Result<XstsToken> {
    if xbl_token.token.expose_secret().trim().is_empty() {
        return Err(AuthError::InvalidInput(
            "Xbox Live token must not be empty".to_owned(),
        ));
    }

    let payload = XstsAuthRequest {
        properties: XstsAuthProperties {
            sandbox_id: XSTS_SANDBOX_ID,
            user_tokens: [xbl_token.token.expose_secret()],
        },
        relying_party: MINECRAFT_RELYING_PARTY,
        token_type: TOKEN_TYPE_JWT,
    };

    let mut response = client
        .post(xsts_auth_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(XBL_CONTRACT_VERSION_HEADER, XBL_CONTRACT_VERSION)
        .json(&payload)
        .send()
        .await?;

    let status = response.status();
    let body =
        read_bounded_text(&mut response, MAX_RESPONSE_BODY_BYTES, "Xbox XSTS response").await?;

    if status == StatusCode::UNAUTHORIZED {
        if let Ok(xsts_error) = serde_json::from_str::<XstsErrorResponse>(&body) {
            return Err(AuthError::Xsts(XstsErrorCode::from_xerr(
                xsts_error.x_err,
                xsts_error.message.unwrap_or_default(),
            )));
        }
        return Err(AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: truncate_error_body(&body),
        });
    }

    if !status.is_success() {
        return Err(AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: truncate_error_body(&body),
        });
    }

    let parsed: XboxAuthResponse = serde_json::from_str(&body)?;
    let claim = extract_primary_xui(status, parsed.display_claims)?;

    Ok(XstsToken {
        token: parsed.token,
        user_hash: claim.uhs,
        xuid: claim.xid.filter(|value| !value.trim().is_empty()),
    })
}

fn extract_primary_xui(status: StatusCode, claims: XboxDisplayClaims) -> Result<XboxXuiClaim> {
    let claim = claims
        .xui
        .into_iter()
        .next()
        .ok_or_else(|| AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: "missing DisplayClaims.xui[0] entry in Xbox response".to_owned(),
        })?;

    if claim.uhs.trim().is_empty() {
        return Err(AuthError::UnexpectedStatus {
            status: status.as_u16(),
            body: "empty DisplayClaims.xui[0].uhs in Xbox response".to_owned(),
        });
    }

    Ok(claim)
}
