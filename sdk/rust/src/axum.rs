//! Axum 0.8 Tower layer for Verity token verification.
//!
//! ```no_run
//! use axum::{Router, routing::post, Extension};
//! use verity::{Client, SiteVerifyResponse};
//! use verity::axum::VerityLayer;
//!
//! let client = Client::builder()
//!     .secret_key("vsk_...")
//!     .server_url("https://captcha.example.com")
//!     .action("signup")
//!     .build()
//!     .unwrap();
//! let app: Router = Router::new()
//!     .route("/signup", post(handler))
//!     .layer(VerityLayer::new(client));
//!
//! async fn handler(Extension(result): Extension<SiteVerifyResponse>) -> String {
//!     result.action
//! }
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Request};
use axum::http::{header, StatusCode};
use axum::response::Response;
use tower::{Layer, Service};

use crate::client::{check_response_with_options, Client, SiteVerifyResponse};
use crate::error::{status_for_code, Error, CODE_MISSING_TOKEN};
use crate::extract::{
    extract_token, is_form_content_type, is_json_content_type, normalize_remote_ip,
    token_from_headers, DEFAULT_TOKEN_FIELD, MAX_FORM_BODY_BYTES,
};

/// Custom error response handler for the axum layer.
pub type ErrorHandler = Arc<dyn Fn(&Error) -> Response + Send + Sync>;

/// Default JSON error response: `{"error":{"code","message"}}`, `Cache-Control: no-store`.
pub fn error_response(error: &Error) -> Response {
    let status = StatusCode::from_u16(status_for_code(error.code()))
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = serde_json::json!({
        "error": {"code": error.code(), "message": error.message()}
    })
    .to_string();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .expect("valid JSON error response")
}

/// Tower layer that verifies Verity tokens and inserts [`SiteVerifyResponse`]
/// into request extensions on success.
#[derive(Clone)]
pub struct VerityLayer {
    client: Client,
    token_field: String,
    max_form_bytes: usize,
    require_assurance: Option<u8>,
    allow_limited: bool,
    on_error: Option<ErrorHandler>,
}

impl VerityLayer {
    /// Build a layer from a configured [`Client`]. `client.action()` and
    /// `client.hostname()` are enforced when set.
    pub fn new(client: Client) -> Self {
        Self {
            client,
            token_field: DEFAULT_TOKEN_FIELD.to_string(),
            max_form_bytes: MAX_FORM_BODY_BYTES,
            require_assurance: None,
            allow_limited: false,
            on_error: None,
        }
    }

    pub fn token_field(mut self, field: impl Into<String>) -> Self {
        self.token_field = field.into();
        self
    }

    pub fn max_form_bytes(mut self, bytes: usize) -> Self {
        self.max_form_bytes = bytes;
        self
    }

    /// Reject successful responses with assurance below `level` (403
    /// `insufficient_assurance`).
    pub fn require_assurance(mut self, level: impl Into<Option<u8>>) -> Self {
        self.require_assurance = level.into();
        self
    }

    /// Permit tokens with `access="limited"`. Limited tokens are rejected by
    /// default with 403 `limited_access`.
    pub fn allow_limited(mut self, allow: bool) -> Self {
        self.allow_limited = allow;
        self
    }

    /// Custom failure response; receives the typed error and returns an axum `Response`.
    pub fn on_error<F>(mut self, handler: F) -> Self
    where
        F: Fn(&Error) -> Response + Send + Sync + 'static,
    {
        self.on_error = Some(Arc::new(handler));
        self
    }

    /// Alias for [`VerityLayer::on_error`].
    pub fn error_handler<F>(self, handler: F) -> Self
    where
        F: Fn(&Error) -> Response + Send + Sync + 'static,
    {
        self.on_error(handler)
    }

    fn fail(&self, error: Error) -> Response {
        match &self.on_error {
            Some(handler) => handler(&error),
            None => error_response(&error),
        }
    }
}

impl<S> Layer<S> for VerityLayer {
    type Service = VerityService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        VerityService {
            inner,
            layer: self.clone(),
        }
    }
}

/// Service produced by [`VerityLayer`].
#[derive(Clone)]
pub struct VerityService<S> {
    inner: S,
    layer: VerityLayer,
}

fn declared_too_large(headers: &axum::http::HeaderMap, max: usize) -> bool {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|length| length > max as u64)
        .unwrap_or(false)
}

impl<S> Service<Request> for VerityService<S>
where
    S: Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let layer = self.layer.clone();
        Box::pin(async move {
            let (mut parts, original_body) = request.into_parts();
            let header_pairs: Vec<(&str, &str)> = parts
                .headers
                .iter()
                .filter_map(|(name, value)| {
                    value.to_str().ok().map(|value| (name.as_str(), value))
                })
                .collect();
            let content_type = parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok());
            let query = parts.uri.query().unwrap_or("").to_string();
            let field = layer.token_field.as_str();

            let mut body = Some(original_body);
            let mut buffered: Option<axum::body::Bytes> = None;
            let token = if let Some(token) = token_from_headers(&header_pairs) {
                Some(token)
            } else if is_json_content_type(content_type.unwrap_or("")) {
                // JSON bodies and query strings are never parsed for tokens.
                extract_token(
                    &header_pairs,
                    content_type,
                    b"",
                    Some(&query),
                    Some(field),
                )
            } else if is_form_content_type(content_type.unwrap_or("")) {
                if declared_too_large(&parts.headers, layer.max_form_bytes) {
                    None
                } else {
                    let read_body = body.take().expect("body present");
                    match to_bytes(read_body, layer.max_form_bytes + 1).await {
                        Ok(bytes) if bytes.len() <= layer.max_form_bytes => {
                            let token = extract_token(
                                &header_pairs,
                                content_type,
                                &bytes,
                                Some(&query),
                                Some(field),
                            );
                            buffered = Some(bytes);
                            token
                        }
                        // Oversized or unreadable form bodies fail closed.
                        _ => None,
                    }
                }
            } else {
                extract_token(
                    &header_pairs,
                    content_type,
                    b"",
                    Some(&query),
                    Some(field),
                )
            };

            let token = match token {
                Some(token) if !token.trim().is_empty() => token,
                _ => {
                    return Ok(layer.fail(Error::for_code(
                        CODE_MISSING_TOKEN,
                        "missing verification token",
                    )))
                }
            };

            let remote_ip = parts
                .extensions
                .get::<ConnectInfo<std::net::SocketAddr>>()
                .map(|info| normalize_remote_ip(Some(&info.0.ip().to_string())))
                .filter(|value| !value.is_empty());

            let client = layer.client.clone();
            let verify_token = token.clone();
            let require_assurance = layer.require_assurance;
            let allow_limited = layer.allow_limited;
            let verified = tokio::task::spawn_blocking(move || {
                let response = client.siteverify(&verify_token, remote_ip.as_deref())?;
                check_response_with_options(
                    &response,
                    client.action(),
                    client.hostname(),
                    require_assurance,
                    allow_limited,
                )?;
                Ok::<_, Error>(response)
            })
            .await;
            let response = match verified {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => return Ok(layer.fail(error)),
                Err(error) => {
                    return Ok(layer.fail(Error::server_unreachable(format!(
                        "verification task failed: {error}"
                    ))))
                }
            };

            parts.extensions.insert(response);
            let request = match buffered {
                Some(bytes) => Request::from_parts(parts, Body::from(bytes)),
                None => Request::from_parts(parts, body.expect("body present")),
            };
            inner.call(request).await
        })
    }
}

/// Convenience helper to read the verified result from request extensions.
pub fn verified(request: &Request) -> Option<&SiteVerifyResponse> {
    request.extensions().get::<SiteVerifyResponse>()
}
