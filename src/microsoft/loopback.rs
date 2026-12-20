//! Optional local `127.0.0.1` loopback callback server for Authorization Code + PKCE.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use crate::account::SecretToken;
use crate::error::{AuthError, Result};

const MAX_REQUEST_BYTES: usize = 8192;
const DEFAULT_CALLBACK_PATH: &str = "/callback";

const HTML_SUCCESS_BODY: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in Complete</title></head><body><h1>Sign-in Complete</h1><p>You may now close this window and return to the application.</p></body></html>";
const HTML_ERROR_BODY: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in Failed</title></head><body><h1>Sign-in Failed</h1><p>Authentication could not be completed. You may close this window and return to the application.</p></body></html>";
const HTML_NOT_FOUND_BODY: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Not Found</title></head><body><p>Not Found</p></body></html>";

/// Parsed authorization callback parameters received by the loopback listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackCallback {
    /// OAuth2 authorization code returned by Microsoft.
    pub code: SecretToken,
    /// CSRF state echoed back by Microsoft.
    pub state: String,
}

/// Lightweight local HTTP callback listener bound strictly to `127.0.0.1`.
///
/// Consuming the server via [`LoopbackServer::wait_for_callback`] immediately drops
/// the listener and releases the TCP port once the OAuth2 redirect is handled or times out.
#[derive(Debug)]
pub struct LoopbackServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    callback_path: String,
}

impl LoopbackServer {
    /// Binds a loopback listener on `127.0.0.1:<port>` expecting callbacks on `callback_path`.
    ///
    /// Pass `port = 0` to let the operating system choose an available ephemeral port.
    /// If `callback_path` is empty, `"/callback"` is used.
    pub async fn bind(port: u16, callback_path: impl Into<String>) -> Result<Self> {
        let normalized_path = normalize_callback_path(callback_path.into());
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;

        Ok(Self {
            listener,
            local_addr,
            callback_path: normalized_path,
        })
    }

    /// Returns the bound local socket address on `127.0.0.1`.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the bound TCP port on `127.0.0.1`.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Returns the full `http://127.0.0.1:<port><callback_path>` redirect URI.
    #[must_use]
    pub fn redirect_uri(&self) -> String {
        format!(
            "http://127.0.0.1:{}{}",
            self.local_addr.port(),
            self.callback_path
        )
    }

    /// Waits up to `timeout` for the browser OAuth2 redirect, replies with a concise HTML
    /// page, and immediately closes the listening socket.
    ///
    /// Non-matching browser probes (such as `/favicon.ico`) receive `404 Not Found` and do
    /// not terminate the wait loop.
    pub async fn wait_for_callback(self, timeout: Duration) -> Result<LoopbackCallback> {
        let Self {
            listener,
            callback_path,
            ..
        } = self;

        let result = tokio::time::timeout(timeout, accept_callback(&listener, &callback_path))
            .await
            .map_err(|_| {
                AuthError::LoopbackIo(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for OAuth2 loopback callback",
                ))
            })?;

        drop(listener);
        result
    }
}

async fn accept_callback(listener: &TcpListener, callback_path: &str) -> Result<LoopbackCallback> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let request_target = match read_request_target(&mut stream).await {
            Ok(Some(target)) => target,
            Ok(None) => {
                write_html_response(&mut stream, "400 Bad Request", HTML_ERROR_BODY).await;
                continue;
            }
            Err(_) => continue,
        };

        let synthetic_url = format!("http://127.0.0.1{request_target}");
        let parsed_url = match Url::parse(&synthetic_url) {
            Ok(url) => url,
            Err(_) => {
                write_html_response(&mut stream, "400 Bad Request", HTML_ERROR_BODY).await;
                continue;
            }
        };

        if parsed_url.path() != callback_path {
            write_html_response(&mut stream, "404 Not Found", HTML_NOT_FOUND_BODY).await;
            continue;
        }

        let mut code: Option<String> = None;
        let mut state: Option<String> = None;
        let mut oauth_error: Option<String> = None;
        let mut oauth_error_description: Option<String> = None;

        for (key, value) in parsed_url.query_pairs() {
            match key.as_ref() {
                "code" if !value.trim().is_empty() => code = Some(value.into_owned()),
                "state" if !value.trim().is_empty() => state = Some(value.into_owned()),
                "error" if !value.trim().is_empty() => oauth_error = Some(value.into_owned()),
                "error_description" => oauth_error_description = Some(value.into_owned()),
                _ => {}
            }
        }

        if let Some(error) = oauth_error {
            write_html_response(&mut stream, "400 Bad Request", HTML_ERROR_BODY).await;
            return Err(AuthError::OAuth2 {
                error,
                description: oauth_error_description.unwrap_or_default(),
            });
        }

        match (code, state) {
            (Some(code), Some(state)) => {
                write_html_response(&mut stream, "200 OK", HTML_SUCCESS_BODY).await;
                return Ok(LoopbackCallback {
                    code: SecretToken::new(code),
                    state,
                });
            }
            _ => {
                write_html_response(&mut stream, "400 Bad Request", HTML_ERROR_BODY).await;
                return Err(AuthError::InvalidInput(
                    "loopback callback missing required code or state query parameter".to_owned(),
                ));
            }
        }
    }
}

async fn read_request_target(stream: &mut TcpStream) -> Result<Option<String>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];

    while buf.len() < MAX_REQUEST_BYTES {
        let bytes_read = stream.read(&mut chunk).await?;
        if bytes_read == 0 {
            break;
        }
        let remaining = MAX_REQUEST_BYTES - buf.len();
        let to_copy = bytes_read.min(remaining);
        buf.extend_from_slice(&chunk[..to_copy]);

        if buf.windows(4).any(|window| window == b"\r\n\r\n")
            || buf.windows(2).any(|window| window == b"\n\n")
        {
            break;
        }
    }

    let request = String::from_utf8_lossy(&buf);
    let first_line = match request.lines().next() {
        Some(line) => line.trim(),
        None => return Ok(None),
    };

    let mut parts = first_line.split_whitespace();
    let method = parts.next();
    let target = parts.next();
    match (method, target) {
        (Some("GET"), Some(path)) if path.starts_with('/') => Ok(Some(path.to_owned())),
        _ => Ok(None),
    }
}

async fn write_html_response(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

fn normalize_callback_path(raw: String) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        DEFAULT_CALLBACK_PATH.to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}
