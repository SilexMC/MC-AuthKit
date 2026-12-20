//! Integration tests for Microsoft authentication models, four-hop exchange, and error mappings.

#![cfg(feature = "microsoft")]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use mc_authkit::microsoft::oauth::{DeviceCodePrompt, MicrosoftOAuthToken};
use mc_authkit::microsoft::xbox::XblToken;
use mc_authkit::microsoft::{
    Endpoints, MicrosoftAuth, MicrosoftAuthConfig, MicrosoftAuthStep, RpsTicketPrefix,
};
use mc_authkit::{Account, AuthError, MicrosoftAccount, Profile, SecretToken, XstsErrorCode};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use url::Url;
use uuid::Uuid;
use wiremock::matchers::{body_json, body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const FIXTURE_DEVICE_CODE_RESPONSE: &str =
    include_str!("fixtures/microsoft_device_code_response.json");
const FIXTURE_OAUTH_TOKEN_RESPONSE: &str =
    include_str!("fixtures/microsoft_oauth_token_response.json");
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
        .with_scope("XboxLive.signin offline_access openid")
        .with_endpoints(Endpoints::default());
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);

    assert_eq!(auth.config().client_id, "example-client-id");
    assert_eq!(auth.config().scope, "XboxLive.signin offline_access openid");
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
    assert!(account.expires_at > Timestamp::now());

    let debug_output = format!("{account:?}");
    assert!(!debug_output.contains("sample-minecraft-jwt-access-token"));
    assert!(!debug_output.contains("sample-ms-oauth-refresh-token"));
    assert!(debug_output.contains("[REDACTED]"));

    let unified: Account = account.into();
    assert_eq!(unified.username(), "SamplePlayer");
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

struct SequenceResponder {
    step: Arc<AtomicUsize>,
    responses: Vec<ResponseTemplate>,
}

impl Respond for SequenceResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let index = self.step.fetch_add(1, Ordering::SeqCst);
        self.responses
            .get(index)
            .cloned()
            .unwrap_or_else(|| ResponseTemplate::new(500))
    }
}

#[tokio::test(start_paused = true)]
async fn device_code_flow_handles_pending_slow_down_and_success() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/oauth2/v2.0/devicecode"))
        .and(body_string_contains("client_id=example-client-id"))
        .and(body_string_contains("scope=XboxLive.signin+offline_access"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_DEVICE_CODE_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let step = Arc::new(AtomicUsize::new(0));
    let responder = SequenceResponder {
        step: Arc::clone(&step),
        responses: vec![
            ResponseTemplate::new(400).set_body_json(json!({
                "error": "authorization_pending",
                "error_description": "User has not yet completed authorization."
            })),
            ResponseTemplate::new(400).set_body_json(json!({
                "error": "slow_down",
                "error_description": "Polling too frequently."
            })),
            ResponseTemplate::new(200).set_body_raw(
                FIXTURE_OAUTH_TOKEN_RESPONSE.as_bytes().to_vec(),
                "application/json",
            ),
        ],
    };

    Mock::given(method("POST"))
        .and(path("/oauth2/v2.0/token"))
        .and(body_string_contains(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code",
        ))
        .and(body_string_contains("client_id=example-client-id"))
        .and(body_string_contains(
            "device_code=sample-opaque-device-code-value",
        ))
        .respond_with(responder)
        .expect(3)
        .mount(&server)
        .await;

    let auth = build_auth(&server, false);
    let prompt = auth.request_device_code().await?;
    assert_eq!(prompt.user_code, "ABCD-1234");
    assert_eq!(prompt.verification_uri, "https://www.microsoft.com/link");
    assert_eq!(prompt.interval, 1);
    assert_eq!(prompt.expires_in, 900);

    let prompt_debug = format!("{prompt:?}");
    assert!(!prompt_debug.contains("sample-opaque-device-code-value"));
    assert!(prompt_debug.contains("[REDACTED]"));

    let started = tokio::time::Instant::now();
    let token = auth.poll_device_code(&prompt).await?;
    let elapsed = started.elapsed();

    assert_eq!(step.load(Ordering::SeqCst), 3);
    // Initial interval (1s) + pending (1s) + slow_down (+5s => 6s) = 8s total virtual time.
    assert!(
        elapsed >= Duration::from_secs(8),
        "expected >= 8s elapsed after slow_down backoff, got {elapsed:?}"
    );
    assert_eq!(
        token.access_token.expose_secret(),
        "sample-ms-oauth-access-token"
    );
    assert_eq!(
        token.refresh_token.as_ref().map(SecretToken::expose_secret),
        Some("sample-ms-oauth-refresh-token")
    );
    assert_eq!(token.expires_in, 3600);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn device_code_poll_handles_expired_token_access_denied_and_local_expiry() -> TestResult {
    for (error_code, description) in [
        ("expired_token", "The device code has expired."),
        (
            "access_denied",
            "The user denied the authorization request.",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": error_code,
                "error_description": description
            })))
            .expect(1)
            .mount(&server)
            .await;

        let auth = build_auth(&server, false);
        let prompt = DeviceCodePrompt {
            user_code: "ABCD-1234".to_owned(),
            verification_uri: "https://www.microsoft.com/link".to_owned(),
            device_code: SecretToken::new("sample-device-code"),
            expires_in: 60,
            interval: 1,
            message: None,
        };

        let err = assert_err(
            auth.poll_device_code(&prompt).await,
            "expected terminal OAuth2 error",
        )?;
        match err {
            AuthError::OAuth2 {
                error,
                description: actual_desc,
            } => {
                assert_eq!(error, error_code);
                assert_eq!(actual_desc, description);
            }
            other => return Err(format!("expected AuthError::OAuth2, got {other:?}").into()),
        }
    }

    // Local deadline expiration without hitting the network when interval >= expires_in.
    let server = MockServer::start().await;
    let auth = build_auth(&server, false);
    let expiring_prompt = DeviceCodePrompt {
        user_code: "ABCD-1234".to_owned(),
        verification_uri: "https://www.microsoft.com/link".to_owned(),
        device_code: SecretToken::new("sample-device-code"),
        expires_in: 2,
        interval: 5,
        message: None,
    };

    let err = assert_err(
        auth.poll_device_code(&expiring_prompt).await,
        "expected local expired_token",
    )?;
    match err {
        AuthError::OAuth2 { error, .. } => assert_eq!(error, "expired_token"),
        other => return Err(format!("expected expired_token, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn device_code_poll_can_be_cancelled_by_dropping_future() -> TestResult {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/v2.0/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "authorization_pending",
            "error_description": "Still waiting."
        })))
        .mount(&server)
        .await;

    let auth = build_auth(&server, false);
    let prompt = DeviceCodePrompt {
        user_code: "ABCD-1234".to_owned(),
        verification_uri: "https://www.microsoft.com/link".to_owned(),
        device_code: SecretToken::new("sample-device-code"),
        expires_in: 900,
        interval: 5,
        message: None,
    };

    let poll_result =
        tokio::time::timeout(Duration::from_secs(7), auth.poll_device_code(&prompt)).await;
    assert!(
        poll_result.is_err(),
        "expected poll_device_code future to be cancelled cleanly by timeout drop"
    );
    Ok(())
}

#[tokio::test]
async fn auth_code_pkce_generates_s256_challenge_and_exchanges_code() -> TestResult {
    let server = MockServer::start().await;
    let config = MicrosoftAuthConfig::new("example-client-id")
        .with_redirect_uri("http://127.0.0.1:25565/callback")
        .with_endpoints(mock_endpoints(&server));
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);

    let challenge = auth.build_auth_code_challenge()?;
    assert_eq!(challenge.redirect_uri, "http://127.0.0.1:25565/callback");

    let challenge_debug = format!("{challenge:?}");
    assert!(!challenge_debug.contains(challenge.pkce_verifier.expose_secret()));
    assert!(challenge_debug.contains("[REDACTED]"));

    let parsed = Url::parse(&challenge.authorize_url)?;
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("client_id").map(String::as_str),
        Some("example-client-id")
    );
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some("http://127.0.0.1:25565/callback")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        params.get("state").map(String::as_str),
        Some(challenge.csrf_state.as_str())
    );

    let expected_s256 = URL_SAFE_NO_PAD.encode(Sha256::digest(
        challenge.pkce_verifier.expose_secret().as_bytes(),
    ));
    assert_eq!(
        params.get("code_challenge").map(String::as_str),
        Some(expected_s256.as_str())
    );

    Mock::given(method("POST"))
        .and(path("/oauth2/v2.0/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("client_id=example-client-id"))
        .and(body_string_contains("code=sample-auth-code-xyz"))
        .and(body_string_contains(format!(
            "code_verifier={}",
            challenge.pkce_verifier.expose_secret()
        )))
        .and(body_string_contains(
            "redirect_uri=http%3A%2F%2F127.0.0.1%3A25565%2Fcallback",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_OAUTH_TOKEN_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let token = auth
        .exchange_auth_code(&challenge, "sample-auth-code-xyz", &challenge.csrf_state)
        .await?;
    assert_eq!(
        token.access_token.expose_secret(),
        "sample-ms-oauth-access-token"
    );
    assert_eq!(
        token.refresh_token.as_ref().map(SecretToken::expose_secret),
        Some("sample-ms-oauth-refresh-token")
    );
    Ok(())
}

#[tokio::test]
async fn auth_code_exchange_rejects_csrf_state_mismatch_without_network_call() -> TestResult {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/v2.0/token"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let config = MicrosoftAuthConfig::new("example-client-id")
        .with_redirect_uri("http://127.0.0.1:25565/callback")
        .with_endpoints(mock_endpoints(&server));
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);

    let challenge = auth.build_auth_code_challenge()?;
    let err = assert_err(
        auth.exchange_auth_code(&challenge, "sample-auth-code-xyz", "tampered-state")
            .await,
        "expected CsrfStateMismatch",
    )?;
    assert!(matches!(err, AuthError::CsrfStateMismatch));
    Ok(())
}

#[tokio::test]
async fn refresh_oauth_token_and_refresh_account_renew_session() -> TestResult {
    let server = MockServer::start().await;

    // Return a refreshed OAuth token without a rotated refresh_token to verify fallback retention.
    Mock::given(method("POST"))
        .and(path("/oauth2/v2.0/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("client_id=example-client-id"))
        .and(body_string_contains("refresh_token=previous-refresh-token"))
        .and(body_string_contains("scope=XboxLive.signin+offline_access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token_type": "Bearer",
            "scope": "XboxLive.signin offline_access",
            "expires_in": 3600,
            "access_token": "sample-ms-oauth-access-token"
        })))
        .expect(1)
        .mount(&server)
        .await;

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
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_PROFILE_RESPONSE.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let auth = build_auth(&server, false);
    let existing = MicrosoftAccount {
        profile: Profile {
            id: Uuid::parse_str("069a79f4-44e9-4726-a5be-fca90e38aaf5")?,
            name: "OldName".to_owned(),
            skin: None,
        },
        access_token: SecretToken::new("expired-mc-token"),
        refresh_token: Some(SecretToken::new("previous-refresh-token")),
        expires_at: Timestamp::now(),
        xuid: None,
    };

    let mut steps = Vec::new();
    let refreshed = auth
        .refresh_account(&existing, |step| steps.push(step))
        .await?;

    assert_eq!(
        steps,
        vec![
            MicrosoftAuthStep::ExchangingOAuthToken,
            MicrosoftAuthStep::AuthenticatingXboxLive,
            MicrosoftAuthStep::AuthorizingXsts,
            MicrosoftAuthStep::AuthenticatingMinecraft,
            MicrosoftAuthStep::FetchingProfile,
        ]
    );
    assert_eq!(refreshed.profile.name, "SamplePlayer");
    assert_eq!(
        refreshed.access_token.expose_secret(),
        "sample-minecraft-jwt-access-token"
    );
    assert_eq!(
        refreshed
            .refresh_token
            .as_ref()
            .map(SecretToken::expose_secret),
        Some("previous-refresh-token")
    );

    let without_refresh = MicrosoftAccount {
        refresh_token: None,
        ..existing
    };
    let err = assert_err(
        auth.refresh_account(&without_refresh, |_| {}).await,
        "expected InvalidInput when refresh_token is missing",
    )?;
    assert!(matches!(err, AuthError::InvalidInput(_)));
    Ok(())
}

#[cfg(feature = "loopback-server")]
#[tokio::test]
async fn loopback_server_captures_callback_ignores_favicon_and_closes_port() -> TestResult {
    use mc_authkit::microsoft::loopback::LoopbackServer;

    let server = LoopbackServer::bind(0, "/callback").await?;
    assert!(server.local_addr().ip().is_loopback());
    let port = server.port();
    let redirect_uri = server.redirect_uri();
    assert_eq!(redirect_uri, format!("http://127.0.0.1:{port}/callback"));

    let client = reqwest::Client::new();
    let sender_task = tokio::spawn(async move {
        let favicon = client
            .get(format!("http://127.0.0.1:{port}/favicon.ico"))
            .send()
            .await?;
        assert_eq!(favicon.status().as_u16(), 404);

        let callback_res = client
            .get(format!(
                "http://127.0.0.1:{port}/callback?code=loopback-code-123&state=loopback-state-456"
            ))
            .send()
            .await?;
        let status = callback_res.status().as_u16();
        let body = callback_res.text().await?;
        Ok::<(u16, String), reqwest::Error>((status, body))
    });

    let callback = server.wait_for_callback(Duration::from_secs(5)).await?;
    assert_eq!(callback.code.expose_secret(), "loopback-code-123");
    assert_eq!(callback.state, "loopback-state-456");

    let callback_debug = format!("{callback:?}");
    assert!(!callback_debug.contains("loopback-code-123"));
    assert!(callback_debug.contains("[REDACTED]"));

    let (status, body) = sender_task.await??;
    assert_eq!(status, 200);
    assert!(body.contains("Sign-in Complete"));

    // Verify the port is closed immediately after wait_for_callback returns.
    let closed_connect = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
    assert!(
        closed_connect.is_err(),
        "expected loopback port {port} to be closed after callback"
    );
    Ok(())
}

#[cfg(feature = "loopback-server")]
#[tokio::test]
async fn loopback_server_surfaces_oauth_error_and_timeout() -> TestResult {
    use mc_authkit::microsoft::loopback::LoopbackServer;

    let server = LoopbackServer::bind(0, "/callback").await?;
    let port = server.port();

    let client = reqwest::Client::new();
    let sender = tokio::spawn(async move {
        let _ = client
            .get(format!(
                "http://127.0.0.1:{port}/callback?error=access_denied&error_description=User+cancelled"
            ))
            .send()
            .await;
    });

    let err = assert_err(
        server.wait_for_callback(Duration::from_secs(5)).await,
        "expected OAuth2 error from loopback callback",
    )?;
    let _ = sender.await;
    match err {
        AuthError::OAuth2 { error, description } => {
            assert_eq!(error, "access_denied");
            assert_eq!(description, "User cancelled");
        }
        other => return Err(format!("expected AuthError::OAuth2, got {other:?}").into()),
    }

    let timeout_server = LoopbackServer::bind(0, "/callback").await?;
    let timeout_err = assert_err(
        timeout_server
            .wait_for_callback(Duration::from_millis(50))
            .await,
        "expected timeout error",
    )?;
    match timeout_err {
        AuthError::LoopbackIo(io_err) => {
            assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut);
        }
        other => return Err(format!("expected LoopbackIo(TimedOut), got {other:?}").into()),
    }
    Ok(())
}
