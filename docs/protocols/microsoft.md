# Microsoft Authentication Protocol

Reference specification for `src/microsoft/`.

## OAuth2 Entry Flows (`oauth.rs`)

1. **Device Code Flow** (two-stage async):
   - Stage 1: `POST` to `Endpoints::device_code_url` with `client_id` and `scope` -> returns `DeviceCodePrompt`.
   - Stage 2: Poll `Endpoints::token_url` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`.
   - Handle `authorization_pending` (continue polling), `slow_down` (increase interval), and terminal errors (`expired_token`, `access_denied`, `bad_verification_code`).
2. **Authorization Code + PKCE** (two-stage, side-effect free):
   - Stage 1: Generate S256 PKCE verifier/challenge and CSRF `state`, returning `AuthCodeChallenge`.
   - Stage 2: Verify callback `state` (returning `AuthError::CsrfStateMismatch` on mismatch) and `POST` to `Endpoints::token_url` with `code` and `code_verifier`.
   - Optional `loopback-server` feature (`loopback.rs`) binds `127.0.0.1` to capture `code` and `state`.
3. **Refresh Flow**:
   - `POST` to `Endpoints::token_url` with `grant_type=refresh_token` and `refresh_token`.
   - `MicrosoftAuth::refresh_account` renews the OAuth2 token (preserving the existing refresh token if Microsoft does not rotate it) and runs the four-hop exchange.

## Four-Hop Token Exchange

1. **Xbox Live (`xbox.rs`)**: `POST` to `Endpoints::xbl_auth_url`.
   - Format `Properties.RpsTicket` using `RpsTicketPrefix::format_ticket`: custom Azure Apps MUST use `RpsTicketPrefix::Delegated` (`d=<access_token>`).
   - Extract `Token` and `DisplayClaims.xui[0].uhs`.
2. **XSTS (`xbox.rs`)**: `POST` to `Endpoints::xsts_auth_url` with `RelyingParty: "rp://api.minecraftservices.com/"`.
   - On HTTP 401, parse `XErr` and `Message` into `XstsErrorCode`:
     - `2148916233` -> `NoXboxAccount`
     - `2148916235` -> `RegionUnavailable`
     - `2148916236` / `2148916237` -> `AdultVerificationRequired`
     - `2148916238` -> `ChildAccountNeedsFamilyConsent`
3. **Minecraft Token (`minecraft.rs`)**: `POST {minecraft_services_base_url}/authentication/login_with_xbox` with `identityToken: "XBL3.0 x={uhs};{xsts_token}"`.
4. **Ownership & Profile (`minecraft.rs`)**:
   - `GET {minecraft_services_base_url}/minecraft/profile` with `Authorization: Bearer <mc_token>`.
   - HTTP 404 maps to `AuthError::NoGameOwnership`.
   - Optional entitlement check via `GET /entitlements/mcstore`.

## Progress Reporting

High-level orchestration (`MicrosoftAuth::complete_with_oauth_token`) emits `MicrosoftAuthStep` milestones (`AuthenticatingXboxLive` -> `AuthorizingXsts` -> `AuthenticatingMinecraft` -> `FetchingProfile`) via `on_progress: impl FnMut(MicrosoftAuthStep)` so UI callers (such as GPUI) can update progress indicators cleanly while keeping atomic step functions (`exchange_xbl`, `exchange_xsts`, `exchange_minecraft_token`, `check_ownership`, `fetch_profile`) available for custom pipelines.

Optional `/entitlements/mcstore` verification during orchestration is controlled by `MicrosoftAuthConfig::check_ownership` (default `false` so Xbox Game Pass accounts are not falsely rejected before `/minecraft/profile`).
