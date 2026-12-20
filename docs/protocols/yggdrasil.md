# Yggdrasil and authlib-injector Protocol

Reference specification for `src/yggdrasil/`.

## authlib-injector (ALI) Discovery (`ali.rs`)

Given a user-supplied server address (which may omit the scheme or point to a web root):

1. Normalize the URL via `normalize_server_url` (default to `https://` when no scheme is provided; reject non-HTTP(S) schemes).
2. Send `GET` to the normalized URL and inspect the `X-Authlib-Injector-API-Location` response header.
3. If the header is present and resolves to a different location (handling both absolute and relative URLs via `url::Url::join`), follow it up to `MAX_ALI_REDIRECTS` (5) hops while rejecting redirect loops.
4. Enforce `MAX_METADATA_BODY_BYTES` (1 MiB) while streaming response chunks, validate that the body is a JSON object, and store the canonical `api_url`, exact `raw_json`, and its standard Base64 encoding (`prefetched_base64`) for `-Dauthlibinjector.yggdrasil.prefetched`.
5. `YggdrasilClient::discover` combines discovery and client initialization, attaching `prefetched_base64` automatically.

## Authentication & Multi-Profile Selection (`mod.rs`)

All endpoints are resolved relative to the canonical `api_url`:

- **`POST /authserver/authenticate`**:
  - Request includes `agent` (`Minecraft`, version `1`), `username`, `password`, `clientToken` (generated as UUIDv4 hex when omitted), and `requestUser: true`.
  - If `selectedProfile` is present -> return `YggdrasilAuthOutcome::Authenticated(YggdrasilAccount)`.
  - If `selectedProfile` is absent and `availableProfiles` is non-empty -> return `YggdrasilAuthOutcome::NeedsProfileSelection(PendingProfileSelection)`.
- **Profile binding (`PendingProfileSelection::select_profile`)**:
  - Validates that the requested `Uuid` is in `available_profiles`, then calls `POST /authserver/refresh` with `accessToken`, `clientToken`, `selectedProfile`, and `requestUser: true` to bind the chosen profile and produce a `YggdrasilAccount`.
- **Session lifecycle**:
  - `POST /authserver/refresh`: Renews an already-bound access token while omitting `selectedProfile` so authlib-injector servers preserve the existing profile binding.
  - `POST /authserver/validate`: Returns `Ok(true)` on 2xx (HTTP 204) and `Ok(false)` on HTTP 403.
  - `POST /authserver/signout`: Invalidates tokens using username and password.

## Error Mapping (`models.rs`)

Non-2xx JSON responses with `error` / `errorMessage` map to `AuthError::Yggdrasil { error, message }`. Non-JSON or unexpected status codes map to `AuthError::UnexpectedStatus`.
