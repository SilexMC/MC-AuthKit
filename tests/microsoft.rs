//! Integration tests for Microsoft authentication models, four-hop exchange, and error mappings.

#![cfg(feature = "microsoft")]

use chrono::Utc;
use mc_authkit::microsoft::oauth::MicrosoftOAuthToken;
use mc_authkit::microsoft::xbox::XblToken;
use mc_authkit::microsoft::{
    Endpoints, MicrosoftAuth, MicrosoftAuthConfig, MicrosoftAuthStep, RpsTicketPrefix,
};
use mc_authkit::{AuthError, SecretToken, XstsErrorCode};
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const FIXTURE_XBL_RESPONSE: &str = include_str!("fixtures/microsoft_xbl_response.json");
const FIXTURE_XSTS_RESPONSE: &str = include_str!("fixtures/microsoft_xsts_response.json");
const FIXTURE_XSTS_ERROR_NO_XBOX: &str =
    include_str!("fixtures/microsoft_xsts_error_2148916233.json");
const FIXTURE_MC_LOGIN_RESPONSE: &str = include_str!("fixtures/microsoft_mc_login_response.json");
const FIXTURE_ENTITLEMENTS_OWNED: &str = include_str!("fixtures/microsoft_entitlements_owned.json");
const FIXTURE_ENTITLEMENTS_EMPTY: &str = include_str!("fixtures/microsoft_entitlements_empty.json");
const FIXTURE_PROFILE_RESPONSE: &str = include_str!("fixtures/microsoft_profile_response.json");
const FIXTURE_PROFILE_NOT_FOUND: &str = include_str!("fixtures/microsoft_profile_not_found.json");

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn assert_err<T: std::fmt::Debug>(
    result: mc_authkit::Result<T>,
    context: &str,
) -> Result<AuthError, Box<dyn std::error::Error>> {
    match result {
        Err(err) => Ok(err),
        Ok(value) => Err(format!("{context}: expected Err, got Ok({value:?})").into()),
    }
}

fn mock_endpoints(server: &MockServer) -> Endpoints {
    let base = server.uri();
    Endpoints {
        device_code_url: format!("{base}/oauth2/v2.0/devicecode"),
        authorize_url: format!("{base}/oauth2/v2.0/authorize"),
        token_url: format!("{base}/oauth2/v2.0/token"),
        xbl_auth_url: format!("{base}/user/authenticate"),
        xsts_auth_url: format!("{base}/xsts/authorize"),
        minecraft_services_base_url: base,
    }
}

fn sample_oauth_token() -> MicrosoftOAuthToken {
    MicrosoftOAuthToken {
        access_token: SecretToken::new("sample-ms-oauth-access-token"),
        refresh_token: Some(SecretToken::new("sample-ms-oauth-refresh-token")),
        expires_in: 3600,
    }
}

fn build_auth(server: &MockServer, check_ownership: bool) -> MicrosoftAuth {
    let config = MicrosoftAuthConfig::new("example-client-id")
        .with_ownership_check(check_ownership)
        .with_endpoints(mock_endpoints(server));
    MicrosoftAuth::new(reqwest::Client::new(), config)
}

#[test]
fn maps_known_xsts_error_codes() {
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_233, ""),
        XstsErrorCode::NoXboxAccount
    );
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_235, ""),
        XstsErrorCode::RegionUnavailable
    );
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_236, ""),
        XstsErrorCode::AdultVerificationRequired {
            code: 2_148_916_236
        }
    );
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_237, ""),
        XstsErrorCode::AdultVerificationRequired {
            code: 2_148_916_237
        }
    );
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_238, ""),
        XstsErrorCode::ChildAccountNeedsFamilyConsent
    );
}

#[test]
fn formats_custom_azure_app_rps_ticket_with_delegated_prefix() {
    let config = MicrosoftAuthConfig::new("example-client-id")
        .with_redirect_uri("http://127.0.0.1:25565/callback")
        .with_endpoints(Endpoints::default());
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);

    assert_eq!(auth.config().client_id, "example-client-id");
    assert_eq!(auth.config().rps_ticket_prefix, RpsTicketPrefix::Delegated);
    assert!(!auth.config().check_ownership);
    assert_eq!(
        RpsTicketPrefix::Delegated.format_ticket("token-123"),
        "d=token-123"
    );
    assert_eq!(
        RpsTicketPrefix::None.format_ticket("token-123"),
        "token-123"
    );
}

#[tokio::test]
async fn complete_four_hop_flow_succeeds_and_reports_progress_in_order() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/user/authenticate"))
        .and(header("accept", "application/json"))
        .and(header("x-xbl-contract-version", "1"))
        .and(body_json(json!({
            "Properties": {
                "AuthMethod": "RPS",
                "SiteName": "user.auth.xboxlive.com",
                "RpsTicket": "d=sample-ms-oauth-access-token"
            },
            "RelyingParty": "http://auth.xboxlive.com",
            "TokenType": "JWT"
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(FIXTURE_XBL_RESPONSE.as_bytes().to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/xsts/authorize"))
        .and(header("accept", "application/json"))
        .and(header("x-xbl-contract-version", "1"))
        .and(body_json(json!({
            "Properties": {
                "SandboxId": "RETAIL",
                "UserTokens": ["sample-xbl-token-value"]
            },
            "RelyingParty": "rp://api.minecraftservices.com/",
            "TokenType": "JWT"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_XSTS_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/authentication/login_with_xbox"))
        .and(header("accept", "application/json"))
        .and(body_json(json!({
            "identityToken": "XBL3.0 x=sample-user-hash-0001;sample-xsts-token-value"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_MC_LOGIN_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/minecraft/profile"))
        .and(header(
            "authorization",
            "Bearer sample-minecraft-jwt-access-token",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_PROFILE_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let auth = build_auth(&server, false);
    let mut steps = Vec::new();
    let account = auth
        .complete_with_oauth_token(&sample_oauth_token(), |step| steps.push(step))
        .await?;

    assert_eq!(
        steps,
        vec![
            MicrosoftAuthStep::AuthenticatingXboxLive,
            MicrosoftAuthStep::AuthorizingXsts,
            MicrosoftAuthStep::AuthenticatingMinecraft,
            MicrosoftAuthStep::FetchingProfile,
        ]
    );
    assert_eq!(
        account.profile.id,
        Uuid::parse_str("069a79f4-44e9-4726-a5be-fca90e38aaf5")?
    );
    assert_eq!(account.profile.name, "SamplePlayer");
    let skin = account
        .profile
        .skin
        .as_ref()
        .ok_or("expected active skin in profile")?;
    assert_eq!(skin.id.as_deref(), Some("skin-active-0002"));
    assert_eq!(
        skin.url,
        "https://textures.minecraft.net/texture/sample-active-skin"
    );
    assert_eq!(skin.variant.as_deref(), Some("SLIM"));
    assert_eq!(
        account.access_token.expose_secret(),
        "sample-minecraft-jwt-access-token"
    );
    assert_eq!(
        account
            .refresh_token
            .as_ref()
            .map(SecretToken::expose_secret),
        Some("sample-ms-oauth-refresh-token")
    );
    assert_eq!(account.xuid.as_deref(), Some("2535000000000001"));
    assert!(account.expires_at > Utc::now());

    let debug_output = format!("{account:?}");
    assert!(!debug_output.contains("sample-minecraft-jwt-access-token"));
    assert!(!debug_output.contains("sample-ms-oauth-refresh-token"));
    assert!(debug_output.contains("[REDACTED]"));
    Ok(())
}

#[tokio::test]
async fn exchange_xbl_respects_rps_ticket_prefix_modes() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/user/authenticate"))
        .and(body_json(json!({
            "Properties": {
                "AuthMethod": "RPS",
                "SiteName": "user.auth.xboxlive.com",
                "RpsTicket": "raw-oauth-token"
            },
            "RelyingParty": "http://auth.xboxlive.com",
            "TokenType": "JWT"
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(FIXTURE_XBL_RESPONSE.as_bytes().to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let config = MicrosoftAuthConfig::new("example-client-id")
        .with_rps_ticket_prefix(RpsTicketPrefix::None)
        .with_endpoints(mock_endpoints(&server));
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);

    let xbl = auth
        .exchange_xbl(&SecretToken::new("raw-oauth-token"))
        .await?;
    assert_eq!(xbl.token.expose_secret(), "sample-xbl-token-value");
    assert_eq!(xbl.user_hash, "sample-user-hash-0001");
    Ok(())
}

#[tokio::test]
async fn exchange_xsts_maps_all_known_401_xerr_codes() -> TestResult {
    let cases = [
        (
            2_148_916_233_u64,
            Some(FIXTURE_XSTS_ERROR_NO_XBOX),
            XstsErrorCode::NoXboxAccount,
        ),
        (2_148_916_235_u64, None, XstsErrorCode::RegionUnavailable),
        (
            2_148_916_236_u64,
            None,
            XstsErrorCode::AdultVerificationRequired {
                code: 2_148_916_236,
            },
        ),
        (
            2_148_916_237_u64,
            None,
            XstsErrorCode::AdultVerificationRequired {
                code: 2_148_916_237,
            },
        ),
        (
            2_148_916_238_u64,
            None,
            XstsErrorCode::ChildAccountNeedsFamilyConsent,
        ),
        (
            2_148_916_999_u64,
            None,
            XstsErrorCode::Unknown {
                code: 2_148_916_999,
                message: "Unexpected XSTS error".to_owned(),
            },
        ),
    ];

    for (xerr, fixture_body, expected) in cases {
        let server = MockServer::start().await;
        let response_body = match fixture_body {
            Some(raw) => raw.to_owned(),
            None => json!({
                "Identity": "0",
                "XErr": xerr,
                "Message": "Unexpected XSTS error",
                "Redirect": "https://start.ui.xboxlive.com/"
            })
            .to_string(),
        };

        Mock::given(method("POST"))
            .and(path("/xsts/authorize"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_raw(response_body.into_bytes(), "application/json"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let auth = build_auth(&server, false);
        let xbl = XblToken {
            token: SecretToken::new("sample-xbl-token-value"),
            user_hash: "sample-user-hash-0001".to_owned(),
        };

        let err = assert_err(auth.exchange_xsts(&xbl).await, "expected XSTS 401 error")?;
        match err {
            AuthError::Xsts(actual) => assert_eq!(actual, expected),
            other => return Err(format!("expected AuthError::Xsts, got {other:?}").into()),
        }
    }

    Ok(())
}

#[tokio::test]
async fn exchange_xsts_401_without_xerr_falls_back_to_unexpected_status() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/xsts/authorize"))
        .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized plain text"))
        .expect(1)
        .mount(&server)
        .await;

    let auth = build_auth(&server, false);
    let xbl = XblToken {
        token: SecretToken::new("sample-xbl-token-value"),
        user_hash: "sample-user-hash-0001".to_owned(),
    };

    let err = assert_err(auth.exchange_xsts(&xbl).await, "expected UnexpectedStatus")?;
    match err {
        AuthError::UnexpectedStatus { status, body } => {
            assert_eq!(status, 401);
            assert!(body.contains("unauthorized plain text"));
        }
        other => return Err(format!("expected UnexpectedStatus, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn fetch_profile_404_maps_to_no_game_ownership() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/minecraft/profile"))
        .respond_with(ResponseTemplate::new(404).set_body_raw(
            FIXTURE_PROFILE_NOT_FOUND.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let auth = build_auth(&server, false);
    let err = assert_err(
        auth.fetch_profile(&SecretToken::new("sample-minecraft-jwt-access-token"))
            .await,
        "expected NoGameOwnership",
    )?;

    assert!(matches!(err, AuthError::NoGameOwnership));
    Ok(())
}

#[tokio::test]
async fn complete_flow_maps_profile_404_to_no_game_ownership() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/user/authenticate"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(FIXTURE_XBL_RESPONSE.as_bytes().to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/xsts/authorize"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_XSTS_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/authentication/login_with_xbox"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_MC_LOGIN_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/minecraft/profile"))
        .respond_with(ResponseTemplate::new(404).set_body_raw(
            FIXTURE_PROFILE_NOT_FOUND.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let auth = build_auth(&server, false);
    let mut steps = Vec::new();
    let err = assert_err(
        auth.complete_with_oauth_token(&sample_oauth_token(), |step| steps.push(step))
            .await,
        "expected NoGameOwnership",
    )?;

    assert!(matches!(err, AuthError::NoGameOwnership));
    assert_eq!(
        steps,
        vec![
            MicrosoftAuthStep::AuthenticatingXboxLive,
            MicrosoftAuthStep::AuthorizingXsts,
            MicrosoftAuthStep::AuthenticatingMinecraft,
            MicrosoftAuthStep::FetchingProfile,
        ]
    );
    Ok(())
}

#[tokio::test]
async fn optional_ownership_check_handles_owned_and_empty_entitlements() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/entitlements/mcstore"))
        .and(header(
            "authorization",
            "Bearer sample-minecraft-jwt-access-token",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_ENTITLEMENTS_OWNED.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let auth = build_auth(&server, true);
    let owned = auth
        .check_ownership(&SecretToken::new("sample-minecraft-jwt-access-token"))
        .await?;
    assert!(owned);

    let empty_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/user/authenticate"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(FIXTURE_XBL_RESPONSE.as_bytes().to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&empty_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/xsts/authorize"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_XSTS_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&empty_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/authentication/login_with_xbox"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_MC_LOGIN_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&empty_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/entitlements/mcstore"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_ENTITLEMENTS_EMPTY.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&empty_server)
        .await;

    let empty_auth = build_auth(&empty_server, true);
    let err = assert_err(
        empty_auth
            .complete_with_oauth_token(&sample_oauth_token(), |_| {})
            .await,
        "expected NoGameOwnership when entitlements list is empty",
    )?;
    assert!(matches!(err, AuthError::NoGameOwnership));
    Ok(())
}

#[tokio::test]
async fn rejects_empty_oauth_token_and_surfaces_unexpected_http_status() -> TestResult {
    let server = MockServer::start().await;
    let auth = build_auth(&server, false);

    let err = assert_err(
        auth.exchange_xbl(&SecretToken::new("   ")).await,
        "expected InvalidInput for blank OAuth token",
    )?;
    assert!(matches!(err, AuthError::InvalidInput(_)));

    Mock::given(method("POST"))
        .and(path("/user/authenticate"))
        .respond_with(ResponseTemplate::new(400).set_body_string("invalid RpsTicket"))
        .expect(1)
        .mount(&server)
        .await;

    let err = assert_err(
        auth.exchange_xbl(&SecretToken::new("sample-ms-oauth-access-token"))
            .await,
        "expected UnexpectedStatus 400",
    )?;
    match err {
        AuthError::UnexpectedStatus { status, body } => {
            assert_eq!(status, 400);
            assert!(body.contains("invalid RpsTicket"));
        }
        other => return Err(format!("expected UnexpectedStatus, got {other:?}").into()),
    }

    Ok(())
}
