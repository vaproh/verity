//! Typed errors and siteverify error-code mapping.

use std::fmt;

pub const CODE_MISSING_TOKEN: &str = "missing_token";
pub const CODE_INVALID_TOKEN: &str = "invalid_token";
pub const CODE_TOKEN_EXPIRED_OR_USED: &str = "token_expired_or_used";
pub const CODE_ACTION_MISMATCH: &str = "action_mismatch";
pub const CODE_HOSTNAME_MISMATCH: &str = "hostname_mismatch";
pub const CODE_IP_MISMATCH: &str = "ip_mismatch";
pub const CODE_MISSING_REMOTE_IP: &str = "missing_remoteip";
pub const CODE_INSUFFICIENT_ASSURANCE: &str = "insufficient_assurance";
pub const CODE_LIMITED_ACCESS: &str = "limited_access";
pub const CODE_INVALID_SECRET: &str = "invalid_secret";
pub const CODE_VERIFICATION_FAILED: &str = "verification_failed";
pub const CODE_RATE_LIMITED: &str = "rate_limited";
pub const CODE_SERVER_UNREACHABLE: &str = "server_unreachable";
pub const CODE_INVALID_SERVER_RESPONSE: &str = "invalid_server_response";
pub const CODE_INVALID_CONFIG: &str = "invalid_config";

/// Typed SDK error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Missing secret key or invalid server URL.
    InvalidConfig(String),
    /// Transport/timeout error (`status_code == 0`) or HTTP 5xx.
    ServerUnreachable { message: String, status_code: u16 },
    /// HTTP 429 from siteverify.
    RateLimited { message: String, status_code: u16 },
    /// Siteverify `success: false`, mapped to an SDK code, or a middleware check.
    Verification {
        code: String,
        message: String,
        status_code: u16,
        error_codes: Vec<String>,
    },
    /// Non-2xx JSON error envelope supplied by the server with another code.
    Api {
        code: String,
        message: String,
        status_code: u16,
    },
    /// Malformed 2xx JSON, or unexpected non-JSON non-429/5xx HTTP response.
    InvalidServerResponse { message: String, status_code: u16 },
}

impl Error {
    pub fn invalid_config(message: impl Into<String>) -> Self {
        Error::InvalidConfig(message.into())
    }

    pub fn server_unreachable(message: impl Into<String>) -> Self {
        Error::ServerUnreachable {
            message: message.into(),
            status_code: 0,
        }
    }

    pub fn invalid_server_response(message: impl Into<String>, status_code: u16) -> Self {
        Error::InvalidServerResponse {
            message: message.into(),
            status_code,
        }
    }

    /// Build the mapped verification error for `error-codes`.
    pub fn from_codes(codes: &[String], status_code: u16) -> Self {
        let (code, message) = map_error_codes(codes);
        Error::Verification {
            code,
            message,
            status_code,
            error_codes: codes.to_vec(),
        }
    }

    /// Synthetic middleware error (for example action/hostname mismatch).
    pub fn for_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        Error::Verification {
            code: code.into(),
            message: message.into(),
            status_code: 0,
            error_codes: Vec::new(),
        }
    }

    pub fn from_http(status: u16, body: &[u8]) -> Self {
        let parsed: Option<serde_json::Value> = serde_json::from_slice(body).ok();
        let (env_code, env_message) = parsed
            .as_ref()
            .and_then(|value| value.get("error"))
            .and_then(|error| error.as_object())
            .map(|error| {
                (
                    error
                        .get("code")
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                        .to_string(),
                    error
                        .get("message")
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                        .to_string(),
                )
            })
            .unwrap_or_default();
        if status == 429 {
            let message = if env_message.is_empty() {
                "rate limited".to_string()
            } else {
                env_message
            };
            return Error::RateLimited {
                message,
                status_code: status,
            };
        }
        if status >= 500 {
            return Error::ServerUnreachable {
                message: format!("verity server returned HTTP {status}"),
                status_code: status,
            };
        }
        if !env_code.is_empty() {
            return Error::Api {
                code: env_code,
                message: env_message,
                status_code: status,
            };
        }
        Error::InvalidServerResponse {
            message: format!("unexpected HTTP {status} from verity server"),
            status_code: status,
        }
    }

    /// SDK/middleware error code string.
    pub fn code(&self) -> &str {
        match self {
            Error::InvalidConfig(_) => CODE_INVALID_CONFIG,
            Error::ServerUnreachable { .. } => CODE_SERVER_UNREACHABLE,
            Error::RateLimited { .. } => CODE_RATE_LIMITED,
            Error::Verification { code, .. } => code,
            Error::Api { code, .. } => code,
            Error::InvalidServerResponse { .. } => CODE_INVALID_SERVER_RESPONSE,
        }
    }

    /// HTTP status returned by Verity (0 for transport errors), matching Go.
    pub fn status_code(&self) -> u16 {
        match self {
            Error::InvalidConfig(_) => 0,
            Error::ServerUnreachable { status_code, .. }
            | Error::RateLimited { status_code, .. }
            | Error::Verification { status_code, .. }
            | Error::Api { status_code, .. }
            | Error::InvalidServerResponse { status_code, .. } => *status_code,
        }
    }

    /// Raw siteverify `error-codes` for verification failures.
    pub fn error_codes(&self) -> &[String] {
        match self {
            Error::Verification { error_codes, .. } => error_codes,
            _ => &[],
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Error::InvalidConfig(message)
            | Error::ServerUnreachable { message, .. }
            | Error::RateLimited { message, .. }
            | Error::Verification { message, .. }
            | Error::Api { message, .. }
            | Error::InvalidServerResponse { message, .. } => message,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message().is_empty() {
            write!(f, "verity: {}", self.code())
        } else {
            write!(f, "verity: {}: {}", self.code(), self.message())
        }
    }
}

impl std::error::Error for Error {}

/// Map raw siteverify `error-codes` to `(sdk_code, message)`.
pub fn map_error_codes(codes: &[String]) -> (String, String) {
    let first = codes.first().map(String::as_str).unwrap_or("");
    match first {
        "missing-input-secret" | "invalid-input-secret" => (
            CODE_INVALID_SECRET.to_string(),
            "site secret key was rejected by the verity server".to_string(),
        ),
        "missing-input-response" => (
            CODE_MISSING_TOKEN.to_string(),
            "missing verification token".to_string(),
        ),
        "invalid-input-response" => (
            CODE_INVALID_TOKEN.to_string(),
            "invalid verification token".to_string(),
        ),
        "timeout-or-duplicate" => (
            CODE_TOKEN_EXPIRED_OR_USED.to_string(),
            "verification token expired or was already used".to_string(),
        ),
        "action-mismatch" => (
            CODE_ACTION_MISMATCH.to_string(),
            "verification token was issued for a different action".to_string(),
        ),
        "ip-mismatch" => (
            CODE_IP_MISMATCH.to_string(),
            "verification token was issued for a different IP address".to_string(),
        ),
        "missing-input-remoteip" => (
            CODE_MISSING_REMOTE_IP.to_string(),
            "remoteip is required for this verification".to_string(),
        ),
        other if !other.is_empty() => (
            CODE_VERIFICATION_FAILED.to_string(),
            format!("verification failed: {other}"),
        ),
        _ => (
            CODE_VERIFICATION_FAILED.to_string(),
            "verification failed".to_string(),
        ),
    }
}

/// HTTP status a middleware should return for an SDK error code.
pub fn status_for_code(code: &str) -> u16 {
    match code {
        CODE_MISSING_TOKEN
        | CODE_INVALID_TOKEN
        | CODE_TOKEN_EXPIRED_OR_USED
        | CODE_ACTION_MISMATCH
        | CODE_HOSTNAME_MISMATCH
        | CODE_IP_MISMATCH
        | CODE_MISSING_REMOTE_IP
        | CODE_INSUFFICIENT_ASSURANCE
        | CODE_LIMITED_ACCESS
        | CODE_VERIFICATION_FAILED => 403,
        CODE_RATE_LIMITED => 429,
        CODE_INVALID_CONFIG => 500,
        _ => 502,
    }
}
