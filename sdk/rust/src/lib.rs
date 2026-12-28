//! Server-side token verification for Verity CAPTCHA (v3.1) and admin device
//! passport management.
//!
//! The core client and extraction helpers are framework-neutral. Optional
//! integrations live behind cargo features:
//! - `axum`: Tower layer inserting [`SiteVerifyResponse`] into request extensions.
//! - `actix-web`: actix-web 4 middleware with the same behaviour.
//! - [`integrity`]: framework-neutral HTML integrity-marker injection (plus
//!   optional `axum`/`actix-web` response middleware).
//! - [`devices`]: full-scope admin API key client for v3.1 gate device
//!   passports (feature-free).

pub mod client;
pub mod devices;
pub mod error;
pub mod extract;
pub mod integrity;

#[cfg(feature = "actix-web")]
pub mod actix;
#[cfg(feature = "axum")]
pub mod axum;

pub use client::{
    check_response, check_response_with_options, AgentInfo, Client, ClientBuilder,
    SiteVerifyResponse, DEFAULT_TIMEOUT, MAX_RESPONSE_BYTES, SITEVERIFY_PATH,
};
pub use devices::{
    AdminClient, AdminClientBuilder, CreateDeviceRequest, Device, ADMIN_DEVICES_PATH,
};
pub use error::{
    map_error_codes, status_for_code, Error, CODE_ACTION_MISMATCH, CODE_HOSTNAME_MISMATCH,
    CODE_INSUFFICIENT_ASSURANCE, CODE_INVALID_CONFIG, CODE_INVALID_SECRET,
    CODE_INVALID_SERVER_RESPONSE, CODE_INVALID_TOKEN, CODE_IP_MISMATCH, CODE_LIMITED_ACCESS,
    CODE_MISSING_REMOTE_IP, CODE_MISSING_TOKEN, CODE_RATE_LIMITED, CODE_SERVER_UNREACHABLE,
    CODE_TOKEN_EXPIRED_OR_USED, CODE_VERIFICATION_FAILED,
};
pub use extract::{
    extract_token, is_form_content_type, is_json_content_type, media_type, normalize_remote_ip,
    read_bounded_body, token_from_form_body, token_from_headers, token_from_query,
    DEFAULT_TOKEN_FIELD, MAX_FORM_BODY_BYTES,
};
pub use integrity::{
    inject_integrity_markers, IntegrityMarker, IntegrityOptions, DEFAULT_FIELD_NAME_PREFIX,
    DEFAULT_MAX_BODY_BYTES,
};
