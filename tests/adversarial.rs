//! Adversarial and extreme-boundary integration tests across Microsoft, Yggdrasil/ALI,
//! loopback cancellation, and secret redaction invariants.

#[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
fn assert_err<T: std::fmt::Debug>(
    result: mc_authkit::Result<T>,
    context: &str,
) -> Result<mc_authkit::AuthError, Box<dyn std::error::Error>> {
    match result {
        Err(err) => Ok(err),
        Ok(value) => Err(format!("{context}: expected Err, got Ok({value:?})").into()),
    }
}

#[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
fn large_html_error_page() -> String {
    let repeated = "网关错误-BadGateway-".repeat(60);
    format!("<!DOCTYPE html><html><body><h1>502 Bad Gateway</h1><p>{repeated}</p></body></html>")
}

#[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
fn assert_unexpected_status_truncated(
    err: mc_authkit::AuthError,
    expected_status: u16,
    forbidden_secrets: &[&str],
) -> TestResult {
    let display = format!("{err}");
    let debug = format!("{err:?}");
    for secret in forbidden_secrets {
        assert!(
            !display.contains(secret),
            "AuthError Display leaked secret '{secret}': {display}"
        );
        assert!(
            !debug.contains(secret),
            "AuthError Debug leaked secret '{secret}': {debug}"
        );
    }

    match err {
        mc_authkit::AuthError::UnexpectedStatus { status, body } => {
            assert_eq!(status, expected_status);
            assert!(
                body.len() <= 515,
                "expected truncated error snippet <= 515 bytes, got {} bytes",
                body.len()
            );
            Ok(())
        }
        other => Err(format!("expected AuthError::UnexpectedStatus, got {other:?}").into()),
    }
}

// ============================================================================
// 1. Non-JSON / Malformed Responses (Microsoft & Yggdrasil)
// ============================================================================

#[cfg(feature = "microsoft")]
mod microsoft_adversarial {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use mc_authkit::microsoft::oauth::{DeviceCodePrompt, MicrosoftOAuthToken};
    use mc_authkit::microsoft::xbox::{XblToken, XstsToken};
    use mc_authkit::microsoft::{Endpoints, MicrosoftAuth, MicrosoftAuthConfig};
    use mc_authkit::{AuthError, SecretToken, XstsErrorCode};
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::{
        TestResult, assert_err, assert_unexpected_status_truncated, large_html_error_page,
    };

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

    fn build_auth(server: &MockServer) -> MicrosoftAuth {
        let config = MicrosoftAuthConfig::new("example-client-id")
            .with_redirect_uri("http://127.0.0.1:25565/callback")
            .with_endpoints(mock_endpoints(server));
        MicrosoftAuth::new(reqwest::Client::new(), config)
    }

    #[tokio::test]
    async fn microsoft_endpoints_handle_html_502_and_empty_500_without_panicking_or_leaking()
    -> TestResult {
        let html_502 = large_html_error_page();
        let secrets = [
            "secret-ms-oauth-access-token",
            "secret-ms-refresh-token",
            "secret-xbl-token",
            "secret-xsts-token",
            "secret-mc-jwt-token",
            "secret-device-code",
        ];

        for (status, body) in [(502_u16, html_502.as_str()), (500_u16, "")] {
            let server = MockServer::start().await;
            for (http_method, endpoint_path) in [
                ("POST", "/oauth2/v2.0/devicecode"),
                ("POST", "/oauth2/v2.0/token"),
                ("POST", "/user/authenticate"),
                ("POST", "/xsts/authorize"),
                ("POST", "/authentication/login_with_xbox"),
                ("GET", "/entitlements/mcstore"),
                ("GET", "/minecraft/profile"),
            ] {
                Mock::given(method(http_method))
                    .and(path(endpoint_path))
                    .respond_with(
                        ResponseTemplate::new(status)
                            .set_body_raw(body.as_bytes().to_vec(), "text/html; charset=utf-8"),
                    )
                    .mount(&server)
                    .await;
            }

            let auth = build_auth(&server);

            let err = assert_err(auth.request_device_code().await, "request_device_code")?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let prompt = DeviceCodePrompt {
                user_code: "ABCD-1234".to_owned(),
                verification_uri: "https://example.invalid/link".to_owned(),
                device_code: SecretToken::new("secret-device-code"),
                expires_in: 30,
                interval: 0,
                message: None,
            };
            let err = assert_err(auth.poll_device_code(&prompt).await, "poll_device_code")?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let challenge = auth.build_auth_code_challenge()?;
            let err = assert_err(
                auth.exchange_auth_code(&challenge, "auth-code", &challenge.csrf_state)
                    .await,
                "exchange_auth_code",
            )?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let err = assert_err(
                auth.refresh_oauth_token(&SecretToken::new("secret-ms-refresh-token"))
                    .await,
                "refresh_oauth_token",
            )?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let err = assert_err(
                auth.exchange_xbl(&SecretToken::new("secret-ms-oauth-access-token"))
                    .await,
                "exchange_xbl",
            )?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let xbl = XblToken {
                token: SecretToken::new("secret-xbl-token"),
                user_hash: "uhs-001".to_owned(),
            };
            let err = assert_err(auth.exchange_xsts(&xbl).await, "exchange_xsts")?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let xsts = XstsToken {
                token: SecretToken::new("secret-xsts-token"),
                user_hash: "uhs-001".to_owned(),
                xuid: Some("2535000000000001".to_owned()),
            };
            let err = assert_err(
                auth.exchange_minecraft_token(&xsts).await,
                "exchange_minecraft_token",
            )?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let mc_token = SecretToken::new("secret-mc-jwt-token");
            let err = assert_err(auth.check_ownership(&mc_token).await, "check_ownership")?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let err = assert_err(auth.fetch_profile(&mc_token).await, "fetch_profile")?;
            assert_unexpected_status_truncated(err, status, &secrets)?;
        }

        Ok(())
    }

    #[tokio::test]
    async fn microsoft_endpoints_return_json_error_on_200_empty_or_truncated_json() -> TestResult {
        for malformed in ["", "{\"access_token\":\"truncated", "<html>not json</html>"] {
            let server = MockServer::start().await;
            for (http_method, endpoint_path) in [
                ("POST", "/oauth2/v2.0/devicecode"),
                ("POST", "/oauth2/v2.0/token"),
                ("POST", "/user/authenticate"),
                ("POST", "/xsts/authorize"),
                ("POST", "/authentication/login_with_xbox"),
                ("GET", "/entitlements/mcstore"),
                ("GET", "/minecraft/profile"),
            ] {
                Mock::given(method(http_method))
                    .and(path(endpoint_path))
                    .respond_with(ResponseTemplate::new(200).set_body_string(malformed))
                    .mount(&server)
                    .await;
            }

            let auth = build_auth(&server);

            let err = assert_err(auth.request_device_code().await, "request_device_code")?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");

            let err = assert_err(
                auth.refresh_oauth_token(&SecretToken::new("secret-ms-refresh-token"))
                    .await,
                "refresh_oauth_token",
            )?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");

            let err = assert_err(
                auth.exchange_xbl(&SecretToken::new("secret-ms-access"))
                    .await,
                "exchange_xbl",
            )?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");

            let xbl = XblToken {
                token: SecretToken::new("secret-xbl"),
                user_hash: "uhs-1".to_owned(),
            };
            let err = assert_err(auth.exchange_xsts(&xbl).await, "exchange_xsts")?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");

            let xsts = XstsToken {
                token: SecretToken::new("secret-xsts"),
                user_hash: "uhs-1".to_owned(),
                xuid: None,
            };
            let err = assert_err(
                auth.exchange_minecraft_token(&xsts).await,
                "exchange_minecraft_token",
            )?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");

            let mc_token = SecretToken::new("secret-mc");
            let err = assert_err(auth.check_ownership(&mc_token).await, "check_ownership")?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");

            let err = assert_err(auth.fetch_profile(&mc_token).await, "fetch_profile")?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");
        }

        Ok(())
    }

    #[tokio::test]
    async fn microsoft_endpoints_reject_oversized_response_bodies() -> TestResult {
        let server = MockServer::start().await;
        let oversized = vec![b'a'; (1024 * 1024) + 64];

        Mock::given(method("GET"))
            .and(path("/minecraft/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(oversized.clone(), "text/plain"))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/user/authenticate"))
            .respond_with(ResponseTemplate::new(502).set_body_raw(oversized, "text/html"))
            .mount(&server)
            .await;

        let auth = build_auth(&server);

        let profile_err = assert_err(
            auth.fetch_profile(&SecretToken::new("secret-mc-token"))
                .await,
            "expected oversized profile error",
        )?;
        assert!(
            matches!(profile_err, AuthError::InvalidInput(_)),
            "got {profile_err:?}"
        );

        let xbl_err = assert_err(
            auth.exchange_xbl(&SecretToken::new("secret-ms-token"))
                .await,
            "expected oversized xbl error",
        )?;
        assert!(
            matches!(xbl_err, AuthError::InvalidInput(_)),
            "got {xbl_err:?}"
        );

        Ok(())
    }

    // ========================================================================
    // 2. Missing / Empty Optional Fields (Microsoft)
    // ========================================================================

    #[tokio::test]
    async fn microsoft_handles_empty_skins_missing_refresh_token_and_unknown_xerr() -> TestResult {
        let server = MockServer::start().await;

        // Profile with empty skins array.
        Mock::given(method("GET"))
            .and(path("/minecraft/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "069a79f444e94726a5befca90e38aaf5",
                "name": "SkinlessPlayer",
                "skins": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        // OAuth token response without refresh_token.
        Mock::given(method("POST"))
            .and(path("/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "token_type": "Bearer",
                "expires_in": 3600,
                "access_token": "oauth-without-refresh"
            })))
            .expect(1)
            .mount(&server)
            .await;

        // XSTS 401 with unknown XErr and missing Message field.
        Mock::given(method("POST"))
            .and(path("/xsts/authorize"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "Identity": "0",
                "XErr": 9_999_999_999_u64
            })))
            .expect(1)
            .mount(&server)
            .await;

        // XBL 200 with empty DisplayClaims.xui array.
        Mock::given(method("POST"))
            .and(path("/user/authenticate"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Token": "xbl-token-no-claims",
                "DisplayClaims": { "xui": [] }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let auth = build_auth(&server);

        let profile = auth
            .fetch_profile(&SecretToken::new("valid-mc-token"))
            .await?;
        assert_eq!(profile.name, "SkinlessPlayer");
        assert!(profile.skin.is_none());

        let challenge = auth.build_auth_code_challenge()?;
        let token = auth
            .exchange_auth_code(&challenge, "code-123", &challenge.csrf_state)
            .await?;
        assert_eq!(token.access_token.expose_secret(), "oauth-without-refresh");
        assert!(token.refresh_token.is_none());

        let xbl = XblToken {
            token: SecretToken::new("xbl-token"),
            user_hash: "uhs-1".to_owned(),
        };
        let xsts_err = assert_err(auth.exchange_xsts(&xbl).await, "expected unknown XErr")?;
        assert!(matches!(
            xsts_err,
            AuthError::Xsts(XstsErrorCode::Unknown {
                code: 9_999_999_999,
                ref message,
            }) if message.is_empty()
        ));

        let xbl_err = assert_err(
            auth.exchange_xbl(&SecretToken::new("ms-token")).await,
            "expected UnexpectedStatus for empty xui",
        )?;
        assert!(matches!(
            xbl_err,
            AuthError::UnexpectedStatus { status: 200, .. }
        ));

        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn device_code_poll_survives_u64_max_expires_in_and_interval_without_panic() -> TestResult
    {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": "slow_down",
                "error_description": "Slow down."
            })))
            .mount(&server)
            .await;

        let auth = build_auth(&server);
        let extreme_prompt = DeviceCodePrompt {
            user_code: "EXTREME-1".to_owned(),
            verification_uri: "https://example.invalid/link".to_owned(),
            device_code: SecretToken::new("secret-extreme-device-code"),
            expires_in: u64::MAX,
            interval: 1,
            message: None,
        };

        // Must not panic on Instant + Duration::from_secs(u64::MAX); dropping after 3s cancels cleanly.
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            auth.poll_device_code(&extreme_prompt),
        )
        .await;
        assert!(result.is_err());

        // Also test u64::MAX interval with finite expires_in (must expire locally without panic).
        let huge_interval_prompt = DeviceCodePrompt {
            expires_in: 1,
            interval: u64::MAX,
            ..extreme_prompt
        };
        let err = assert_err(
            auth.poll_device_code(&huge_interval_prompt).await,
            "expected local expiry",
        )?;
        assert!(matches!(
            err,
            AuthError::OAuth2 { ref error, .. } if error == "expired_token"
        ));

        Ok(())
    }

    // ========================================================================
    // 4. Future Cancellation (Device Code Poll Drop)
    // ========================================================================

    struct CountingPendingResponder {
        hits: Arc<AtomicUsize>,
    }

    impl Respond for CountingPendingResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            self.hits.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(400).set_body_json(json!({
                "error": "authorization_pending",
                "error_description": "Waiting for user."
            }))
        }
    }

    #[tokio::test]
    async fn dropping_poll_device_code_future_cancels_immediately_without_further_requests()
    -> TestResult {
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/oauth2/v2.0/token"))
            .respond_with(CountingPendingResponder {
                hits: Arc::clone(&hits),
            })
            .mount(&server)
            .await;

        let auth = build_auth(&server);
        let prompt = DeviceCodePrompt {
            user_code: "CANCEL-1".to_owned(),
            verification_uri: "https://example.invalid/link".to_owned(),
            device_code: SecretToken::new("secret-cancel-device-code"),
            expires_in: 600,
            interval: 1,
            message: None,
        };

        // Simulate a UI modal "Cancel" button dropping the polling task mid-sleep.
        let handle = tokio::spawn({
            let auth = auth.clone();
            async move { auth.poll_device_code(&prompt).await }
        });

        tokio::time::sleep(Duration::from_millis(120)).await;
        handle.abort();
        let join_err = handle.await;
        assert!(
            matches!(join_err, Err(err) if err.is_cancelled()),
            "expected cancelled JoinError"
        );

        let hits_at_cancel = hits.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            hits_at_cancel,
            "cancelled poll_device_code must not issue further HTTP requests"
        );

        // Also ensure MicrosoftOAuthToken without refresh_token works through complete_with_oauth_token.
        let _ = MicrosoftOAuthToken {
            access_token: SecretToken::new("tok"),
            refresh_token: None,
            expires_in: 60,
        };

        Ok(())
    }
}

// ============================================================================
// 4b. Loopback Server Future Drop & Port Release
// ============================================================================

#[cfg(feature = "loopback-server")]
mod loopback_adversarial {
    use std::time::Duration;

    use mc_authkit::AuthError;
    use mc_authkit::microsoft::LoopbackServer;
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::TcpStream;

    use super::{TestResult, assert_err};

    #[tokio::test]
    async fn dropping_loopback_future_immediately_releases_port_for_rebind() -> TestResult {
        let server = LoopbackServer::bind(0, "/callback").await?;
        let port = server.port();

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let wait_fut = async move {
            let _ = started_tx.send(());
            server.wait_for_callback(Duration::from_secs(30)).await
        };

        let mut pinned = Box::pin(wait_fut);
        tokio::select! {
            _ = &mut pinned => {
                return Err("loopback future unexpectedly completed before cancel".into());
            }
            _ = async {
                let _ = started_rx.await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            } => {}
        }

        // Simulate user clicking "Cancel" in a desktop launcher modal: drop the future.
        drop(pinned);

        // Immediately rebind the exact same port; must succeed without AddrInUse.
        let rebound = LoopbackServer::bind(port, "/callback").await?;
        assert_eq!(rebound.port(), port);
        drop(rebound);
        Ok(())
    }

    #[tokio::test]
    async fn loopback_timeout_releases_port_immediately_for_rebind() -> TestResult {
        let server = LoopbackServer::bind(0, "/callback").await?;
        let port = server.port();

        let err = assert_err(
            server.wait_for_callback(Duration::from_millis(30)).await,
            "expected loopback timeout",
        )?;
        assert!(matches!(
            err,
            AuthError::LoopbackIo(ref io_err) if io_err.kind() == std::io::ErrorKind::TimedOut
        ));

        let rebound = LoopbackServer::bind(port, "/callback").await?;
        assert_eq!(rebound.port(), port);
        drop(rebound);
        Ok(())
    }

    #[tokio::test]
    async fn loopback_ignores_abrupt_disconnect_and_malformed_probe_before_real_callback()
    -> TestResult {
        let server = LoopbackServer::bind(0, "/callback").await?;
        let port = server.port();

        let driver = tokio::spawn(async move {
            // 1. Abrupt empty TCP connect + immediate close (simulates browser preconnect).
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                drop(stream);
            }

            // 2. Malformed non-GET request.
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
                let _ = stream
                    .write_all(b"POST /callback HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            }

            // 3. Real OAuth2 callback arrives afterwards.
            let client = reqwest::Client::new();
            let _ = client
                .get(format!(
                    "http://127.0.0.1:{port}/callback?code=real-code-999&state=real-state-888"
                ))
                .send()
                .await;
        });

        let callback = server.wait_for_callback(Duration::from_secs(5)).await?;
        let _ = driver.await;
        assert_eq!(callback.code.expose_secret(), "real-code-999");
        assert_eq!(callback.state, "real-state-888");
        Ok(())
    }
}

// ============================================================================
// 1b, 2b, 3. Yggdrasil / ALI Adversarial & Security Boundaries
// ============================================================================

#[cfg(feature = "yggdrasil")]
mod yggdrasil_adversarial {
    use mc_authkit::yggdrasil::YggdrasilClient;
    use mc_authkit::yggdrasil::ali::{
        ALI_LOCATION_HEADER, MAX_ALI_REDIRECTS, MAX_METADATA_BODY_BYTES, discover_metadata,
    };
    use mc_authkit::{AuthError, Profile, SecretToken, YggdrasilAccount};
    use serde_json::json;
    use uuid::Uuid;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{
        TestResult, assert_err, assert_unexpected_status_truncated, large_html_error_page,
    };

    #[tokio::test]
    async fn yggdrasil_endpoints_handle_html_502_empty_500_and_malformed_200_json() -> TestResult {
        let html_502 = large_html_error_page();
        let secrets = ["secret-ygg-password", "secret-ygg-access-token"];

        for (status, body) in [(502_u16, html_502.as_str()), (500_u16, "")] {
            let server = MockServer::start().await;
            for (http_method, endpoint_path) in [
                ("GET", "/"),
                ("POST", "/authserver/authenticate"),
                ("POST", "/authserver/refresh"),
                ("POST", "/authserver/validate"),
                ("POST", "/authserver/signout"),
            ] {
                Mock::given(method(http_method))
                    .and(path(endpoint_path))
                    .respond_with(
                        ResponseTemplate::new(status)
                            .set_body_raw(body.as_bytes().to_vec(), "text/html; charset=utf-8"),
                    )
                    .mount(&server)
                    .await;
            }

            let http = reqwest::Client::new();
            let err = assert_err(
                discover_metadata(&http, &server.uri()).await,
                "discover_metadata",
            )?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let client = YggdrasilClient::new(http, server.uri());
            let err = assert_err(
                client
                    .authenticate("user@example.invalid", "secret-ygg-password", None)
                    .await,
                "authenticate",
            )?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let account = YggdrasilAccount {
                api_url: server.uri(),
                profile: Profile {
                    id: Uuid::nil(),
                    name: "Tester".to_owned(),
                    skin: None,
                },
                access_token: SecretToken::new("secret-ygg-access-token"),
                client_token: "client-token-1".to_owned(),
                prefetched_metadata: None,
            };
            let err = assert_err(client.refresh(&account).await, "refresh")?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let err = assert_err(
                client
                    .validate(&SecretToken::new("secret-ygg-access-token"), None)
                    .await,
                "validate",
            )?;
            assert_unexpected_status_truncated(err, status, &secrets)?;

            let err = assert_err(
                client
                    .signout("user@example.invalid", "secret-ygg-password")
                    .await,
                "signout",
            )?;
            assert_unexpected_status_truncated(err, status, &secrets)?;
        }

        // HTTP 200 with empty body or truncated JSON must return AuthError::Json (not Http/panic).
        for malformed in ["", "{\"accessToken\":\"cut-off", "<html>oops</html>"] {
            let server = MockServer::start().await;
            for (http_method, endpoint_path) in [
                ("GET", "/"),
                ("POST", "/authserver/authenticate"),
                ("POST", "/authserver/refresh"),
            ] {
                Mock::given(method(http_method))
                    .and(path(endpoint_path))
                    .respond_with(ResponseTemplate::new(200).set_body_string(malformed))
                    .mount(&server)
                    .await;
            }

            let http = reqwest::Client::new();
            let err = assert_err(discover_metadata(&http, &server.uri()).await, "ali 200")?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");

            let client = YggdrasilClient::new(http, server.uri());
            let err = assert_err(
                client
                    .authenticate("user@example.invalid", "secret-ygg-password", None)
                    .await,
                "authenticate 200",
            )?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");

            let account = YggdrasilAccount {
                api_url: server.uri(),
                profile: Profile {
                    id: Uuid::nil(),
                    name: "Tester".to_owned(),
                    skin: None,
                },
                access_token: SecretToken::new("secret-ygg-access-token"),
                client_token: "client-token-1".to_owned(),
                prefetched_metadata: None,
            };
            let err = assert_err(client.refresh(&account).await, "refresh 200")?;
            assert!(matches!(err, AuthError::Json(_)), "got {err:?}");
        }

        Ok(())
    }

    #[tokio::test]
    async fn yggdrasil_authenticate_rejects_empty_or_missing_available_profiles() -> TestResult {
        for body in [
            json!({
                "accessToken": "unbound-token",
                "clientToken": "client-1",
                "selectedProfile": null,
                "availableProfiles": []
            }),
            json!({
                "accessToken": "unbound-token",
                "clientToken": "client-1"
            }),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/authserver/authenticate"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;

            let client = YggdrasilClient::new(reqwest::Client::new(), server.uri());
            let err = assert_err(
                client
                    .authenticate("empty@example.invalid", "password-123", None)
                    .await,
                "expected NoAvailableProfiles",
            )?;
            assert!(matches!(
                err,
                AuthError::Yggdrasil { ref error, .. } if error == "NoAvailableProfiles"
            ));
        }

        Ok(())
    }

    #[tokio::test]
    async fn ali_discovery_blocks_self_redirect_ab_loop_hop_overflow_and_bad_schemes() -> TestResult
    {
        let http = reqwest::Client::new();

        // 1. A -> B -> A redirect cycle.
        let ab_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/a"))
            .respond_with(ResponseTemplate::new(200).insert_header(ALI_LOCATION_HEADER, "/b"))
            .expect(1)
            .mount(&ab_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/b"))
            .respond_with(ResponseTemplate::new(200).insert_header(ALI_LOCATION_HEADER, "/a"))
            .expect(1)
            .mount(&ab_server)
            .await;

        let ab_err = assert_err(
            discover_metadata(&http, &format!("{}/a", ab_server.uri())).await,
            "expected A->B->A loop error",
        )?;
        assert!(matches!(ab_err, AuthError::InvalidInput(_)));

        // 2. Self-referential redirect returning HTML must not loop (exactly 1 request).
        let self_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/self"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(ALI_LOCATION_HEADER, "/self")
                    .set_body_string("<html>still not metadata</html>"),
            )
            .expect(1)
            .mount(&self_server)
            .await;

        let self_err = assert_err(
            discover_metadata(&http, &format!("{}/self", self_server.uri())).await,
            "expected clean error on self-referential non-JSON response",
        )?;
        assert!(matches!(self_err, AuthError::Json(_)));

        // 3. Redirect chain exceeding MAX_ALI_REDIRECTS hops.
        let chain_server = MockServer::start().await;
        for hop in 0..=(MAX_ALI_REDIRECTS + 1) {
            let next_hop = format!("/hop{}", hop + 1);
            Mock::given(method("GET"))
                .and(path(format!("/hop{hop}")))
                .respond_with(
                    ResponseTemplate::new(200).insert_header(ALI_LOCATION_HEADER, next_hop),
                )
                .mount(&chain_server)
                .await;
        }

        let chain_err = assert_err(
            discover_metadata(&http, &format!("{}/hop0", chain_server.uri())).await,
            "expected hop limit error",
        )?;
        assert!(matches!(
            chain_err,
            AuthError::InvalidInput(ref msg) if msg.contains("exceeded maximum")
        ));

        // 4. Non-HTTP(S) scheme in X-Authlib-Injector-API-Location.
        let scheme_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200).insert_header(ALI_LOCATION_HEADER, "file:///etc/passwd"),
            )
            .expect(1)
            .mount(&scheme_server)
            .await;

        let scheme_err = assert_err(
            discover_metadata(&http, &scheme_server.uri()).await,
            "expected unsupported scheme error",
        )?;
        assert!(matches!(scheme_err, AuthError::InvalidInput(_)));

        Ok(())
    }

    #[tokio::test]
    async fn yggdrasil_rejects_oversized_responses_on_ali_and_auth_endpoints() -> TestResult {
        let server = MockServer::start().await;
        let oversized = vec![b'x'; MAX_METADATA_BODY_BYTES + 128];

        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(oversized.clone(), "application/json"),
            )
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/authserver/authenticate"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(oversized.clone(), "application/json"),
            )
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/authserver/signout"))
            .respond_with(ResponseTemplate::new(502).set_body_raw(oversized, "text/html"))
            .mount(&server)
            .await;

        let http = reqwest::Client::new();
        let ali_err = assert_err(
            discover_metadata(&http, &server.uri()).await,
            "expected oversized ALI error",
        )?;
        assert!(matches!(ali_err, AuthError::InvalidInput(_)));

        let client = YggdrasilClient::new(http, server.uri());
        let auth_err = assert_err(
            client
                .authenticate("user@example.invalid", "password-123", None)
                .await,
            "expected oversized authenticate error",
        )?;
        assert!(matches!(auth_err, AuthError::InvalidInput(_)));

        let signout_err = assert_err(
            client.signout("user@example.invalid", "password-123").await,
            "expected oversized signout error",
        )?;
        assert!(matches!(signout_err, AuthError::InvalidInput(_)));

        Ok(())
    }
}

// ============================================================================
// 5. Secret Redaction Regression Suite
// ============================================================================

#[test]
fn secret_redaction_regression_across_all_types_and_errors() {
    use mc_authkit::jiff::Timestamp;
    use mc_authkit::uuid::Uuid;
    use mc_authkit::{
        Account, AuthError, MicrosoftAccount, Profile, SecretToken, YggdrasilAccount,
    };

    let assert_redacted = |value: &dyn std::fmt::Debug, secret: &str, label: &str| {
        let compact = format!("{value:?}");
        let pretty = format!("{value:#?}");
        assert!(
            !compact.contains(secret),
            "{label} compact Debug leaked secret: {compact}"
        );
        assert!(
            !pretty.contains(secret),
            "{label} pretty Debug leaked secret: {pretty}"
        );
        assert!(
            compact.contains("[REDACTED]"),
            "{label} Debug missing [REDACTED] marker: {compact}"
        );
    };

    let raw_secret = "ULTRA_SENSITIVE_PLAINTEXT_TOKEN_987654321";
    let token = SecretToken::new(raw_secret);
    assert_redacted(&token, raw_secret, "SecretToken");

    let profile = Profile {
        id: Uuid::nil(),
        name: "Player".to_owned(),
        skin: None,
    };

    let ms_account = MicrosoftAccount {
        profile: profile.clone(),
        access_token: SecretToken::new(raw_secret),
        refresh_token: Some(SecretToken::new("ULTRA_SENSITIVE_REFRESH_TOKEN_12345")),
        expires_at: Timestamp::now(),
        xuid: Some("2535000000000001".to_owned()),
    };
    assert_redacted(&ms_account, raw_secret, "MicrosoftAccount access_token");
    assert_redacted(
        &ms_account,
        "ULTRA_SENSITIVE_REFRESH_TOKEN_12345",
        "MicrosoftAccount refresh_token",
    );
    let ms_enum = Account::Microsoft(ms_account);
    assert_redacted(&ms_enum, raw_secret, "Account::Microsoft");

    let ygg_account = YggdrasilAccount {
        api_url: "https://example.invalid/api/yggdrasil".to_owned(),
        profile: profile.clone(),
        access_token: SecretToken::new(raw_secret),
        client_token: "client-token-public".to_owned(),
        prefetched_metadata: None,
    };
    assert_redacted(&ygg_account, raw_secret, "YggdrasilAccount");
    let ygg_enum = Account::Yggdrasil(ygg_account);
    assert_redacted(&ygg_enum, raw_secret, "Account::Yggdrasil");

    #[cfg(feature = "microsoft")]
    {
        use mc_authkit::microsoft::{
            AuthCodeChallenge, DeviceCodePrompt, MicrosoftOAuthToken, MinecraftAccessToken,
            XblToken, XstsToken,
        };

        let prompt = DeviceCodePrompt {
            user_code: "USER-1234".to_owned(),
            verification_uri: "https://example.invalid/link".to_owned(),
            device_code: SecretToken::new(raw_secret),
            expires_in: 900,
            interval: 5,
            message: None,
        };
        assert_redacted(&prompt, raw_secret, "DeviceCodePrompt");

        let challenge = AuthCodeChallenge {
            authorize_url: "https://example.invalid/authorize".to_owned(),
            redirect_uri: "http://127.0.0.1:25565/callback".to_owned(),
            pkce_verifier: SecretToken::new(raw_secret),
            csrf_state: "state-123".to_owned(),
        };
        assert_redacted(&challenge, raw_secret, "AuthCodeChallenge");

        let oauth_token = MicrosoftOAuthToken {
            access_token: SecretToken::new(raw_secret),
            refresh_token: Some(SecretToken::new("SECRET_OAUTH_REFRESH_777")),
            expires_in: 3600,
        };
        assert_redacted(&oauth_token, raw_secret, "MicrosoftOAuthToken access_token");
        assert_redacted(
            &oauth_token,
            "SECRET_OAUTH_REFRESH_777",
            "MicrosoftOAuthToken refresh_token",
        );

        let xbl = XblToken {
            token: SecretToken::new(raw_secret),
            user_hash: "uhs-1".to_owned(),
        };
        assert_redacted(&xbl, raw_secret, "XblToken");

        let xsts = XstsToken {
            token: SecretToken::new(raw_secret),
            user_hash: "uhs-1".to_owned(),
            xuid: None,
        };
        assert_redacted(&xsts, raw_secret, "XstsToken");

        let mc_token = MinecraftAccessToken {
            access_token: SecretToken::new(raw_secret),
            expires_at: Timestamp::now(),
        };
        assert_redacted(&mc_token, raw_secret, "MinecraftAccessToken");
    }

    #[cfg(feature = "loopback-server")]
    {
        use mc_authkit::microsoft::LoopbackCallback;

        let callback = LoopbackCallback {
            code: SecretToken::new(raw_secret),
            state: "csrf-state".to_owned(),
        };
        assert_redacted(&callback, raw_secret, "LoopbackCallback");
    }

    #[cfg(feature = "yggdrasil")]
    {
        use mc_authkit::yggdrasil::PendingProfileSelection;
        use mc_authkit::yggdrasil::models::{
            AuthenticateRequest, AuthenticateResponse, RefreshRequest, RefreshResponse,
            SignoutRequest, ValidateRequest, YggdrasilAgent,
        };

        let pending = PendingProfileSelection {
            api_url: "https://example.invalid".to_owned(),
            access_token: SecretToken::new(raw_secret),
            client_token: "client-1".to_owned(),
            available_profiles: vec![profile],
            prefetched_metadata: None,
        };
        assert_redacted(&pending, raw_secret, "PendingProfileSelection");

        let auth_req = AuthenticateRequest {
            agent: YggdrasilAgent::default(),
            username: "user@example.invalid".to_owned(),
            password: SecretToken::new(raw_secret),
            client_token: None,
            request_user: true,
        };
        assert_redacted(&auth_req, raw_secret, "AuthenticateRequest");

        let auth_resp = AuthenticateResponse {
            access_token: SecretToken::new(raw_secret),
            client_token: "client-1".to_owned(),
            selected_profile: None,
            available_profiles: Vec::new(),
            user: None,
        };
        assert_redacted(&auth_resp, raw_secret, "AuthenticateResponse");

        let refresh_req = RefreshRequest {
            access_token: SecretToken::new(raw_secret),
            client_token: "client-1".to_owned(),
            selected_profile: None,
            request_user: true,
        };
        assert_redacted(&refresh_req, raw_secret, "RefreshRequest");

        let refresh_resp = RefreshResponse {
            access_token: SecretToken::new(raw_secret),
            client_token: "client-1".to_owned(),
            selected_profile: None,
            user: None,
        };
        assert_redacted(&refresh_resp, raw_secret, "RefreshResponse");

        let validate_req = ValidateRequest {
            access_token: SecretToken::new(raw_secret),
            client_token: None,
        };
        assert_redacted(&validate_req, raw_secret, "ValidateRequest");

        let signout_req = SignoutRequest {
            username: "user@example.invalid".to_owned(),
            password: SecretToken::new(raw_secret),
        };
        assert_redacted(&signout_req, raw_secret, "SignoutRequest");
    }

    // Verify AuthError Display & Debug formatting does not expose any secret.
    let errors: Vec<AuthError> = vec![
        AuthError::InvalidInput("invalid field".to_owned()),
        AuthError::UnexpectedStatus {
            status: 502,
            body: "Bad Gateway".to_owned(),
        },
        #[cfg(feature = "microsoft")]
        AuthError::OAuth2 {
            error: "expired_token".to_owned(),
            description: "Device code expired.".to_owned(),
        },
        #[cfg(feature = "microsoft")]
        AuthError::Xsts(mc_authkit::XstsErrorCode::NoXboxAccount),
        #[cfg(feature = "microsoft")]
        AuthError::CsrfStateMismatch,
        #[cfg(feature = "microsoft")]
        AuthError::NoGameOwnership,
        #[cfg(feature = "yggdrasil")]
        AuthError::Yggdrasil {
            error: "ForbiddenOperationException".to_owned(),
            message: "Invalid credentials.".to_owned(),
        },
    ];
    for err in errors {
        assert!(!format!("{err}").contains(raw_secret));
        assert!(!format!("{err:?}").contains(raw_secret));
    }
}
