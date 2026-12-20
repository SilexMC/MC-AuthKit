# Yggdrasil and authlib-injector Protocol

Reference specification for `src/yggdrasil/`.

## authlib-injector (ALI) Discovery (`ali.rs`)

Given a user-supplied server address (which may omit the scheme or point to a web root):

1. Normalize the URL (default to `https://` when no scheme is provided).
2. Send `GET` to the normalized URL and inspect the `X-Authlib-Injector-API-Location` response header.
3. If the header is present and resolves to a different location (handling both absolute and relative URLs), follow it once to the canonical API root and fetch the metadata JSON.
4. Store the canonical `api_url`, the exact `raw_json` response body, and its standard Base64 encoding as `prefetched_base64` for `-Dauthlibinjector.yggdrasil.prefetched`.

## Authentication & Multi-Profile Selection (`mod.rs`)

All endpoints are relative to the canonical `api_url`:

- **`POST /authserver/authenticate`**:
  - Request includes `agent` (`Minecraft`, version `1`), `username`, `password`, optional `clientToken`, and `requestUser: true`.
  - If `selectedProfile` is present -> return `YggdrasilAuthOutcome::Authenticated(YggdrasilAccount)`.
  - If `selectedProfile` is absent and `availableProfiles` is non-empty -> return `YggdrasilAuthOutcome::NeedsProfileSelection(PendingProfileSelection)`.
- **Profile binding (`PendingProfileSelection`)**:
  - Call `POST /authserver/refresh` with `accessToken`, `clientToken`, and `selectedProfile` to bind the chosen profile and produce a `YggdrasilAccount`.
- **Session lifecycle**:
  - `POST /authserver/refresh`: Renews an access token while preserving profile binding.
  - `POST /authserver/validate`: Returns `Ok(true)` on HTTP 204 and `Ok(false)` on HTTP 403.
  - `POST /authserver/signout`: Invalidates tokens using username and password.

## Error Mapping (`models.rs`)

Non-2xx JSON responses with `error` / `errorMessage` map to `AuthError::Yggdrasil { error, message }`. Non-JSON or unexpected status codes map to `AuthError::UnexpectedStatus`.
