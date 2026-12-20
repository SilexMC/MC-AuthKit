# Known Pitfalls

Document non-obvious protocol traps and integration gotchas here so they are never reintroduced.

## 1. Custom Azure App `RpsTicket` Requires `d=` Prefix

When authenticating with Xbox Live (`user.auth.xboxlive.com/user/authenticate`) using a custom Azure App `client_id`, `Properties.RpsTicket` MUST be formatted as `"d=<ms_access_token>"` (`RpsTicketPrefix::Delegated`). Omitting `d=` causes Xbox Live to reject the token with HTTP 400.

## 2. XSTS Errors Arrive as HTTP 401 with Numeric `XErr`

Xbox XSTS failures (missing Xbox account, region block, child family consent) return HTTP 401 with a JSON body containing a numeric `XErr` field. Always attempt to parse `XErr` before falling back to a generic HTTP status error.

## 3. authlib-injector `X-Authlib-Injector-API-Location` Can Be Relative

Third-party Yggdrasil servers may return either an absolute URL (`https://example.com/api/yggdrasil/`) or a relative path (`/api/yggdrasil/`) in `X-Authlib-Injector-API-Location`. Always resolve it against the request URL via `url::Url::join` and guard against redirect loops.

## 4. Base64 `prefetched` Must Encode the Raw Metadata Response

Encode the exact raw metadata JSON returned by the canonical ALI API root (without re-serializing or altering keys/whitespace) into standard Base64 for `-Dauthlibinjector.yggdrasil.prefetched`.

## 5. GPUI + Tokio Runtime Bridge in Desktop Launchers

`reqwest` relies on a Tokio reactor for connection pooling and timeouts. Desktop launchers built on GPUI (which runs its own executor) must drive `mc-authkit` futures inside a Tokio runtime handle (for example via `gpui-tokio` or a shared `tokio::runtime::Handle`) to avoid `"there is no reactor running"` panics.

## 6. Secret Leakage Through `Debug` Logs

Never derive `Debug` directly on raw token or password fields. Always wrap credentials in `SecretToken` (which redacts `Debug` as `"[REDACTED]"` and zeroizes memory on drop via `ZeroizeOnDrop`).

## 7. Omitting `selectedProfile` on Bound Yggdrasil `/authserver/refresh`

Yggdrasil / authlib-injector servers reject `POST /authserver/refresh` with `IllegalArgumentException` if `selectedProfile` is sent for an access token that already has a bound profile. Only include `selectedProfile` when binding an unbound token via `PendingProfileSelection::select_profile`, and omit it during routine `YggdrasilClient::refresh`.

## 8. Bounded HTTP Body Reads & Consistent `AuthError::Json` Mapping

Never call unbounded `response.text().await` or `response.json().await` on untrusted authentication endpoints. Read bodies through the shared 1 MiB bounded reader in `src/http.rs` and decode with `serde_json::from_str` so oversized responses are rejected before allocating unbounded memory and malformed 200 payloads map consistently to `AuthError::Json` (not `AuthError::Http`).

## 9. Avoiding `Instant` / `Duration` Overflow in Device Code Polling

Remote OAuth2 servers can return extreme `expires_in` or `interval` values (up to `u64::MAX`). Always use `Instant::checked_add` and `Duration::saturating_add` in `poll_device_code` instead of unchecked `+` / `+=` to prevent runtime panics.

## 10. Browser Speculative Pre-Connections on `LoopbackServer`

Desktop browsers routinely open speculative TCP connections to `127.0.0.1` and close or reset unused sockets immediately. `LoopbackServer` must ignore per-connection read errors and continue accepting until the real callback arrives, times out, or the future is dropped.
