//! Blocking siteverify client built on `ureq`.

use std::io::Read;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{
    Error, CODE_ACTION_MISMATCH, CODE_HOSTNAME_MISMATCH, CODE_INSUFFICIENT_ASSURANCE,
    CODE_LIMITED_ACCESS,
};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
pub const SITEVERIFY_PATH: &str = "/api/v1/siteverify";
pub const MAX_RESPONSE_BYTES: usize = 1 << 20;

/// Verified agent details for `agent_policy` tokens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct AgentInfo {
    #[serde(default)]
    pub class: String,
    #[serde(default)]
    pub crawler: String,
    #[serde(default)]
    pub verified: bool,
}

/// Response of `POST /api/v1/siteverify`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct SiteVerifyResponse {
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub sitekey: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub challenge_ts: Option<String>,
    #[serde(default)]
    pub challenge_type: String,
    #[serde(default, rename = "error-codes")]
    pub error_codes: Vec<String>,
    #[serde(default)]
    pub assurance: Option<u8>,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub agent: Option<AgentInfo>,
}

impl SiteVerifyResponse {
    pub fn is_success(&self) -> bool {
        self.success
    }

    /// Map a `success: false` response to its typed SDK error.
    pub fn to_error(&self) -> Option<Error> {
        if self.success {
            None
        } else {
            Some(Error::from_codes(&self.error_codes, 200))
        }
    }
}

#[derive(Serialize)]
struct SiteVerifyRequest<'a> {
    secret: &'a str,
    response: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remoteip: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'a str>,
}

pub(crate) fn validate_server_url(server_url: &str) -> Result<String, Error> {
    if server_url.trim().is_empty() {
        return Err(Error::invalid_config("server URL is required"));
    }
    let trimmed = server_url.trim();
    if trimmed.chars().any(char::is_whitespace) {
        return Err(Error::invalid_config(
            "server URL must be an absolute http(s) URL",
        ));
    }
    let raw = trimmed.trim_end_matches('/');
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(Error::invalid_config(
            "server URL must be an absolute http(s) URL",
        ));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(Error::invalid_config(
            "server URL must be an absolute http(s) URL",
        ));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.starts_with(':') {
        return Err(Error::invalid_config(
            "server URL must be an absolute http(s) URL",
        ));
    }
    Ok(raw.to_string())
}

/// Builder for [`Client`].
#[derive(Clone, Default)]
pub struct ClientBuilder {
    secret_key: Option<String>,
    server_url: Option<String>,
    timeout: Option<Duration>,
    action: Option<String>,
    hostname: Option<String>,
}

impl std::fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientBuilder")
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "<redacted>"),
            )
            .field("server_url", &self.server_url)
            .field("timeout", &self.timeout)
            .field("action", &self.action)
            .field("hostname", &self.hostname)
            .finish()
    }
}

impl ClientBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn secret_key(mut self, secret_key: impl Into<String>) -> Self {
        self.secret_key = Some(secret_key.into());
        self
    }

    pub fn server_url(mut self, server_url: impl Into<String>) -> Self {
        self.server_url = Some(server_url.into());
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self
    }

    pub fn hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostname = Some(hostname.into());
        self
    }

    pub fn build(self) -> Result<Client, Error> {
        let secret_key = self.secret_key.unwrap_or_default();
        if secret_key.trim().is_empty() {
            return Err(Error::invalid_config("secret key is required"));
        }
        let server_url = validate_server_url(&self.server_url.unwrap_or_default())?;
        let timeout = match self.timeout {
            Some(timeout) if !timeout.is_zero() => timeout,
            _ => DEFAULT_TIMEOUT,
        };
        let action = self.action.filter(|value| !value.is_empty());
        let hostname = self.hostname.filter(|value| !value.is_empty());
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(timeout)
            .timeout(timeout)
            .build();
        Ok(Client {
            secret_key,
            server_url,
            timeout,
            action,
            hostname,
            agent,
        })
    }
}

/// Blocking Verity siteverify client.
#[derive(Clone)]
pub struct Client {
    secret_key: String,
    server_url: String,
    timeout: Duration,
    action: Option<String>,
    hostname: Option<String>,
    agent: ureq::Agent,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("server_url", &self.server_url)
            .field("timeout", &self.timeout)
            .field("action", &self.action)
            .field("hostname", &self.hostname)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Create a client with the default 5s timeout and no action/hostname check.
    pub fn new(
        secret_key: impl Into<String>,
        server_url: impl Into<String>,
    ) -> Result<Self, Error> {
        ClientBuilder::new()
            .secret_key(secret_key)
            .server_url(server_url)
            .build()
    }

    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    pub fn secret_key(&self) -> &str {
        &self.secret_key
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn action(&self) -> Option<&str> {
        self.action.as_deref()
    }

    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    /// Redeem a token with `POST {server_url}/api/v1/siteverify`.
    ///
    /// A `success: false` response is returned as `Ok(response)`; inspect
    /// [`SiteVerifyResponse::is_success`] / `error_codes` or call
    /// [`SiteVerifyResponse::to_error`]. Transport errors, timeouts, HTTP 429
    /// and other non-2xx responses return `Err(Error)`.
    pub fn siteverify(
        &self,
        token: &str,
        remote_ip: Option<&str>,
    ) -> Result<SiteVerifyResponse, Error> {
        self.siteverify_with_action(token, remote_ip, self.action.as_deref().unwrap_or(""))
    }

    /// Redeem a token while sending an explicit expected action to siteverify.
    /// An empty action omits the field.
    pub fn siteverify_with_action(
        &self,
        token: &str,
        remote_ip: Option<&str>,
        action: &str,
    ) -> Result<SiteVerifyResponse, Error> {
        let payload = SiteVerifyRequest {
            secret: &self.secret_key,
            response: token,
            remoteip: remote_ip.filter(|value| !value.is_empty()),
            action: Some(action).filter(|value| !value.is_empty()),
        };
        let url = format!("{}{}", self.server_url, SITEVERIFY_PATH);
        let result = self
            .agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("Accept", "application/json")
            .send_json(&payload);
        match result {
            Ok(response) => {
                let status = response.status();
                if !(200..=299).contains(&status) {
                    let body = read_body_limited(response).unwrap_or_default();
                    return Err(Error::from_http(status as u16, &body));
                }
                let body = read_body_limited(response)?;
                parse_response(status as u16, &body)
            }
            Err(ureq::Error::Status(status, response)) => {
                let body = read_body_limited(response).unwrap_or_default();
                Err(Error::from_http(status as u16, &body))
            }
            Err(ureq::Error::Transport(transport)) => {
                Err(Error::server_unreachable(transport.to_string()))
            }
        }
    }
}

pub(crate) fn read_body_limited(response: ureq::Response) -> Result<Vec<u8>, Error> {
    let mut reader = response.into_reader().take(MAX_RESPONSE_BYTES as u64);
    let mut body = Vec::new();
    reader
        .read_to_end(&mut body)
        .map_err(|error| Error::server_unreachable(error.to_string()))?;
    Ok(body)
}

fn parse_response(status: u16, body: &[u8]) -> Result<SiteVerifyResponse, Error> {
    let value: Value = serde_json::from_slice(body).map_err(|_| {
        Error::invalid_server_response("malformed siteverify response", status)
    })?;
    if !value.is_object() {
        return Err(Error::invalid_server_response(
            "malformed siteverify response",
            status,
        ));
    }
    serde_json::from_value(value).map_err(|_| {
        Error::invalid_server_response("malformed siteverify response", status)
    })
}

/// Enforce success, action and hostname on a parsed response.
pub fn check_response(
    response: &SiteVerifyResponse,
    action: Option<&str>,
    hostname: Option<&str>,
) -> Result<(), Error> {
    check_response_with_options(response, action, hostname, None, false)
}

/// Enforce success, action, hostname, limited access and assurance on a parsed
/// response.
pub fn check_response_with_options(
    response: &SiteVerifyResponse,
    action: Option<&str>,
    hostname: Option<&str>,
    require_assurance: Option<u8>,
    allow_limited: bool,
) -> Result<(), Error> {
    if !response.success {
        return Err(response.to_error().unwrap_or_else(|| {
            Error::from_codes(&response.error_codes, 200)
        }));
    }
    if let Some(expected) = action.filter(|value| !value.is_empty()) {
        if response.action != expected {
            return Err(Error::for_code(
                CODE_ACTION_MISMATCH,
                "verification token was issued for a different action",
            ));
        }
    }
    if let Some(expected) = hostname.filter(|value| !value.is_empty()) {
        if response.hostname != expected {
            return Err(Error::for_code(
                CODE_HOSTNAME_MISMATCH,
                "verification token was issued for a different hostname",
            ));
        }
    }
    if response.access != ""
        && response.access != "full"
        && !(response.access == "limited" && allow_limited)
    {
        let message = if response.access == "limited" {
            "limited access token is not allowed"
        } else {
            "access level is not allowed"
        };
        return Err(Error::for_code(CODE_LIMITED_ACCESS, message));
    }
    if let Some(required) = require_assurance {
        if response.assurance.unwrap_or(0) < required {
            return Err(Error::for_code(
                CODE_INSUFFICIENT_ASSURANCE,
                "verification assurance is below the required level",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    #[test]
    fn validates_config() {
        assert!(Client::new("", "https://captcha.example.com").is_err());
        assert!(Client::new("   ", "https://captcha.example.com").is_err());
        assert!(Client::new("vsk_abc", "").is_err());
        assert!(Client::new("vsk_abc", "/api").is_err());
        assert!(Client::new("vsk_abc", "ftp://captcha.example.com").is_err());
        assert!(Client::new("vsk_abc", "https://").is_err());
        assert!(Client::new("vsk_abc", "https:///path").is_err());
        let client = Client::new("vsk_abc", "https://captcha.example.com///").unwrap();
        assert_eq!(client.server_url(), "https://captcha.example.com");
        assert_eq!(client.timeout(), DEFAULT_TIMEOUT);
        assert_eq!(client.action(), None);
        assert_eq!(client.hostname(), None);
    }

    #[test]
    fn builder_sets_fields_and_defaults_timeout() {
        let client = Client::builder()
            .secret_key("vsk_abc")
            .server_url("http://127.0.0.1:8080")
            .timeout(Duration::from_secs(2))
            .action("signup")
            .hostname("app.example.com")
            .build()
            .unwrap();
        assert_eq!(client.timeout(), Duration::from_secs(2));
        assert_eq!(client.action(), Some("signup"));
        assert_eq!(client.hostname(), Some("app.example.com"));
        let defaulted = Client::builder()
            .secret_key("vsk_abc")
            .server_url("http://127.0.0.1:8080")
            .timeout(Duration::ZERO)
            .build()
            .unwrap();
        assert_eq!(defaulted.timeout(), DEFAULT_TIMEOUT);
    }

    #[test]
    fn builder_and_client_debug_redact_secret_key() {
        let builder = Client::builder()
            .secret_key("vsk_super_secret_value")
            .server_url("https://captcha.example.com")
            .timeout(Duration::from_secs(2))
            .action("signup")
            .hostname("app.example.com");
        let text = format!("{builder:?}");
        assert!(!text.contains("vsk_"), "{text}");
        assert!(!text.contains("super_secret"), "{text}");
        assert!(text.contains("redacted"), "{text}");
        assert!(text.contains("https://captcha.example.com"), "{text}");
        assert!(text.contains("signup"), "{text}");
        assert!(text.contains("app.example.com"), "{text}");
        assert!(text.contains("timeout"), "{text}");
        let client = builder.build().unwrap();
        let client_text = format!("{client:?}");
        assert!(!client_text.contains("vsk_"), "{client_text}");
        assert!(!client_text.contains("super_secret"), "{client_text}");
    }

    #[test]
    fn siteverify_total_deadline_rejects_trickling_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = br#"{"success":true,"action":"signup"}"#;
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let started = Instant::now();
            for byte in body {
                if started.elapsed() > Duration::from_secs(1) {
                    break;
                }
                thread::sleep(Duration::from_millis(80));
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
            }
        });
        let client = Client::builder()
            .secret_key("vsk_secret")
            .server_url(format!("http://{addr}"))
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let started = Instant::now();
        let error = client.siteverify("vfy_token", None).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(error, Error::ServerUnreachable { status_code: 0, .. }),
            "{error:?}"
        );
        assert!(elapsed < Duration::from_millis(600), "elapsed {elapsed:?}");
        let _ = server.join();
    }

    #[test]
    fn error_mapping_helpers() {
        let err = Error::from_codes(&["invalid-input-response".to_string()], 200);
        assert_eq!(err.code(), "invalid_token");
        assert_eq!(err.status_code(), 200);
        assert_eq!(err.error_codes(), &["invalid-input-response".to_string()]);
        assert_eq!(
            Error::from_http(429, br#"{"error":{"code":"rate_limited","message":"slow down"}}"#).code(),
            "rate_limited"
        );
        assert_eq!(
            Error::from_http(429, br#"{"error":{"code":"rate_limited","message":"slow down"}}"#).message(),
            "slow down"
        );
        assert_eq!(Error::from_http(429, b"plain").message(), "rate limited");
        assert_eq!(Error::from_http(503, b"x").code(), "server_unreachable");
        assert_eq!(Error::from_http(503, b"x").status_code(), 503);
        let api = Error::from_http(400, br#"{"error":{"code":"invalid_request","message":"bad"}}"#);
        assert_eq!(api.code(), "invalid_request");
        assert_eq!(api.status_code(), 400);
        let plain = Error::from_http(404, b"not found");
        assert_eq!(plain.code(), "invalid_server_response");
    }

    #[test]
    fn response_helpers_and_checks() {
        let ok = SiteVerifyResponse {
            success: true,
            action: "login".to_string(),
            hostname: "app.example.com".to_string(),
            ..Default::default()
        };
        assert!(ok.is_success());
        assert!(ok.to_error().is_none());
        assert!(check_response(&ok, Some("login"), Some("app.example.com")).is_ok());
        assert_eq!(
            check_response(&ok, Some("signup"), None).unwrap_err().code(),
            "action_mismatch"
        );
        assert_eq!(
            check_response(&ok, None, Some("other.example.com"))
                .unwrap_err()
                .code(),
            "hostname_mismatch"
        );
        let failed = SiteVerifyResponse {
            success: false,
            error_codes: vec!["timeout-or-duplicate".to_string()],
            ..Default::default()
        };
        assert!(!failed.is_success());
        assert_eq!(failed.to_error().unwrap().code(), "token_expired_or_used");
        assert_eq!(
            check_response(&failed, None, None).unwrap_err().code(),
            "token_expired_or_used"
        );
    }
}
