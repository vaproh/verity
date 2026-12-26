//! Server-side token verification for Verity CAPTCHA.
//!
//! The core client and extraction helpers are framework-neutral. Optional
//! integrations live behind cargo features:
//! - `axum`: Tower layer inserting [`SiteVerifyResponse`] into request extensions.
//! - `actix-web`: actix-web 4 middleware with the same behaviour.

pub mod client;
pub mod error;
pub mod extract;

#[cfg(feature = "actix-web")]
pub mod actix;
#[cfg(feature = "axum")]
pub mod axum;

pub use client::{
    check_response, Client, ClientBuilder, SiteVerifyResponse, DEFAULT_TIMEOUT,
    MAX_RESPONSE_BYTES, SITEVERIFY_PATH,
};
pub use error::{
    map_error_codes, status_for_code, Error, CODE_ACTION_MISMATCH, CODE_HOSTNAME_MISMATCH,
    CODE_INVALID_CONFIG, CODE_INVALID_SECRET, CODE_INVALID_SERVER_RESPONSE, CODE_INVALID_TOKEN,
    CODE_MISSING_TOKEN, CODE_RATE_LIMITED, CODE_SERVER_UNREACHABLE, CODE_TOKEN_EXPIRED_OR_USED,
    CODE_VERIFICATION_FAILED,
};
pub use extract::{
    extract_token, is_form_content_type, is_json_content_type, media_type, normalize_remote_ip,
    read_bounded_body, token_from_form_body, token_from_headers, token_from_query,
    DEFAULT_TOKEN_FIELD, MAX_FORM_BODY_BYTES,
};
