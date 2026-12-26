//! actix-web 4 middleware for Verity token verification.
//!
//! ```no_run
//! use actix_web::{web, App, HttpServer, HttpMessage, HttpRequest, HttpResponse};
//! use verity::{Client, SiteVerifyResponse};
//! use verity::actix::Verity;
//!
//! let client = Client::builder()
//!     .secret_key("vsk_...")
//!     .server_url("https://captcha.example.com")
//!     .action("signup")
//!     .build()
//!     .unwrap();
//!
//! // App::new().wrap(Verity::new(client)).route("/signup", web::post().to(handler))
//! async fn handler(req: HttpRequest) -> HttpResponse {
//!     let result = req.extensions().get::<SiteVerifyResponse>().cloned();
//!     HttpResponse::Ok().json(result.map(|value| value.action))
//! }
//! ```

use std::rc::Rc;
use std::sync::Arc;

use actix_web::body::{BodySize, BoxBody, EitherBody, MessageBody};
use actix_web::dev::{forward_ready, Payload, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header;
use actix_web::http::Method;
use actix_web::http::StatusCode;
use actix_web::{Error as ActixError, HttpMessage, HttpResponse};
use futures_util::future::{ready, LocalBoxFuture, Ready};
use futures_util::StreamExt;

use crate::client::{check_response_with_options, Client, SiteVerifyResponse};
use crate::error::{status_for_code, Error, CODE_MISSING_TOKEN};
use crate::extract::{
    extract_token, is_form_content_type, is_json_content_type, normalize_remote_ip,
    token_from_headers, DEFAULT_TOKEN_FIELD, MAX_FORM_BODY_BYTES,
};
use crate::integrity::{inject_integrity_markers, IntegrityMarker, IntegrityOptions};

/// Custom error response handler for the actix-web middleware.
pub type ErrorHandler = Arc<dyn Fn(&Error) -> HttpResponse + Send + Sync>;

/// Default JSON error response: `{"error":{"code","message"}}`, `Cache-Control: no-store`.
pub fn error_response(error: &Error) -> HttpResponse {
    let status = StatusCode::from_u16(status_for_code(error.code()))
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = HttpResponse::build(status).json(serde_json::json!({
        "error": {"code": error.code(), "message": error.message()}
    }));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    response
}

/// actix-web middleware verifying the token before the wrapped service.
#[derive(Clone)]
pub struct Verity {
    client: Client,
    token_field: String,
    max_form_bytes: usize,
    require_assurance: Option<u8>,
    allow_limited: bool,
    on_error: Option<ErrorHandler>,
}

impl Verity {
    /// Build middleware from a configured [`Client`]. `client.action()` and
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

    /// Custom failure response; receives the typed error and returns an `HttpResponse`.
    pub fn on_error<F>(mut self, handler: F) -> Self
    where
        F: Fn(&Error) -> HttpResponse + Send + Sync + 'static,
    {
        self.on_error = Some(Arc::new(handler));
        self
    }

    /// Alias for [`Verity::on_error`].
    pub fn error_handler<F>(self, handler: F) -> Self
    where
        F: Fn(&Error) -> HttpResponse + Send + Sync + 'static,
    {
        self.on_error(handler)
    }

    fn fail(&self, error: Error) -> HttpResponse {
        match &self.on_error {
            Some(handler) => handler(&error),
            None => error_response(&error),
        }
    }
}

/// Alias for [`Verity`].
pub type VerityMiddleware = Verity;

impl<S, B> Transform<S, ServiceRequest> for Verity
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = ActixError;
    type Transform = VerityMiddlewareService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(VerityMiddlewareService {
            service: Rc::new(service),
            layer: self.clone(),
        }))
    }
}

/// Service produced by the actix-web middleware.
pub struct VerityMiddlewareService<S> {
    service: Rc<S>,
    layer: Verity,
}

fn declared_too_large(req: &ServiceRequest, max: usize) -> bool {
    req.headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|length| length > max as u64)
        .unwrap_or(false)
}

async fn read_payload(mut payload: Payload, max: usize) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = payload.next().await {
        match chunk {
            Ok(bytes) => {
                if data.len() + bytes.len() > max {
                    return None;
                }
                data.extend_from_slice(&bytes);
            }
            Err(_) => return None,
        }
    }
    Some(data)
}

impl<S, B> Service<ServiceRequest> for VerityMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = ActixError;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let layer = self.layer.clone();
        Box::pin(async move {
            let (header_pairs, content_type, query, remote_ip) = {
                let request = req.request();
                let header_pairs: Vec<(String, String)> = request
                    .headers()
                    .iter()
                    .filter_map(|(name, value)| {
                        value
                            .to_str()
                            .ok()
                            .map(|value| (name.as_str().to_string(), value.to_string()))
                    })
                    .collect();
                let content_type = request
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
                let query = request.query_string().to_string();
                let remote_ip = request
                    .peer_addr()
                    .map(|addr| normalize_remote_ip(Some(&addr.ip().to_string())))
                    .unwrap_or_default();
                (header_pairs, content_type, query, remote_ip)
            };
            let header_refs: Vec<(&str, &str)> = header_pairs
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            let field = layer.token_field.as_str();

            let mut token = token_from_headers(&header_refs);
            if token.is_none() {
                if is_json_content_type(content_type.as_deref().unwrap_or("")) {
                    token = extract_token(
                        &header_refs,
                        content_type.as_deref(),
                        b"",
                        Some(&query),
                        Some(field),
                    );
                } else if is_form_content_type(content_type.as_deref().unwrap_or("")) {
                    if declared_too_large(&req, layer.max_form_bytes) {
                        token = None;
                    } else {
                        let payload = {
                            let (_, payload_slot) = req.parts_mut();
                            payload_slot.take()
                        };
                        match read_payload(payload, layer.max_form_bytes).await {
                            Some(bytes) => {
                                token = extract_token(
                                    &header_refs,
                                    content_type.as_deref(),
                                    &bytes,
                                    Some(&query),
                                    Some(field),
                                );
                                if token.is_some() {
                                    req.set_payload(Payload::from(bytes));
                                }
                            }
                            // Oversized/unreadable form bodies fail closed.
                            None => token = None,
                        }
                    }
                } else {
                    token = extract_token(
                        &header_refs,
                        content_type.as_deref(),
                        b"",
                        Some(&query),
                        Some(field),
                    );
                }
            }

            let token = match token {
                Some(token) if !token.trim().is_empty() => token,
                _ => {
                    let error = Error::for_code(CODE_MISSING_TOKEN, "missing verification token");
                    let (head, _payload) = req.into_parts();
                    let response = layer.fail(error);
                    return Ok(ServiceResponse::new(head, response)
                        .map_into_right_body::<B>());
                }
            };

            let client = layer.client.clone();
            let verify_token = token.clone();
            let verify_remote_ip = if remote_ip.is_empty() {
                None
            } else {
                Some(remote_ip)
            };
            let require_assurance = layer.require_assurance;
            let allow_limited = layer.allow_limited;
            let verified = actix_web::web::block(move || {
                let response = client.siteverify(&verify_token, verify_remote_ip.as_deref())?;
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
            let result: Result<SiteVerifyResponse, Error> = match verified {
                Ok(Ok(response)) => Ok(response),
                Ok(Err(error)) => Err(error),
                Err(error) => Err(Error::server_unreachable(format!(
                    "verification task failed: {error}"
                ))),
            };
            let response = match result {
                Ok(response) => response,
                Err(error) => {
                    let (head, _payload) = req.into_parts();
                    let response = layer.fail(error);
                    return Ok(ServiceResponse::new(head, response)
                        .map_into_right_body::<B>());
                }
            };

            req.extensions_mut().insert(response);
            service
                .call(req)
                .await
                .map(|response| response.map_into_left_body::<BoxBody>())
        })
    }
}

/// actix-web 4 middleware injecting Verity integrity markers into
/// `text/html` responses up to [`IntegrityOptions::max_body_bytes`].
///
/// Responses with other content types, `HEAD` requests, declared/known bodies
/// above the cap, and streaming/unknown-length HTML bodies are passed through
/// untouched (the streaming limitation avoids consuming an unbounded body for
/// a middleware that cannot replay it). Rewritten responses get a recalculated
/// `Content-Length` and `Cache-Control: no-store`; status and other headers are
/// preserved.
#[derive(Clone)]
pub struct Integrity {
    markers: Vec<IntegrityMarker>,
    options: IntegrityOptions,
}

impl Integrity {
    /// Build middleware with default options (2 MiB cap, no directive,
    /// `x-svc-` field prefix).
    pub fn new(markers: impl IntoIterator<Item = IntegrityMarker>) -> Self {
        Self {
            markers: markers.into_iter().collect(),
            options: IntegrityOptions::default(),
        }
    }

    /// Build middleware with explicit options.
    pub fn with_options(
        markers: impl IntoIterator<Item = IntegrityMarker>,
        options: IntegrityOptions,
    ) -> Self {
        Self {
            markers: markers.into_iter().collect(),
            options: options.normalized(),
        }
    }

    /// Override options after construction.
    pub fn options(mut self, options: IntegrityOptions) -> Self {
        self.options = options.normalized();
        self
    }
}

/// Alias for [`Integrity`].
pub type IntegrityMiddleware = Integrity;

impl<S, B> Transform<S, ServiceRequest> for Integrity
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = ActixError;
    type Transform = IntegrityMiddlewareService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(IntegrityMiddlewareService {
            service: Rc::new(service),
            layer: self.clone(),
        }))
    }
}

/// Service produced by the actix-web integrity middleware.
pub struct IntegrityMiddlewareService<S> {
    service: Rc<S>,
    layer: Integrity,
}

impl<S, B> Service<ServiceRequest> for IntegrityMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = ActixError;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let layer = self.layer.clone();
        Box::pin(async move {
            let is_head = req.method() == Method::HEAD;
            let response = service.call(req).await?;
            if is_head || layer.markers.is_empty() {
                return Ok(response.map_into_left_body::<BoxBody>());
            }
            let status = response.response().status();
            if status.is_informational()
                || status == StatusCode::NO_CONTENT
                || status == StatusCode::NOT_MODIFIED
                || response
                    .response()
                    .headers()
                    .get(header::CONTENT_ENCODING)
                    .map(|value| !value.as_bytes().iter().all(u8::is_ascii_whitespace))
                    .unwrap_or(false)
            {
                return Ok(response.map_into_left_body::<BoxBody>());
            }
            let is_html = response
                .response()
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.to_ascii_lowercase().contains("text/html"))
                .unwrap_or(false);
            if !is_html {
                return Ok(response.map_into_left_body::<BoxBody>());
            }
            let opts = layer.options.normalized();
            let declared_too_large = response
                .response()
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(|length| length > opts.max_body_bytes as u64)
                .unwrap_or(false);
            if declared_too_large {
                return Ok(response.map_into_left_body::<BoxBody>());
            }
            // Unknown-length/streaming HTML is left untouched because consuming
            // it would prevent replaying an oversized body.
            match response.response().body().size() {
                BodySize::Sized(size) if size <= opts.max_body_bytes as u64 => {}
                BodySize::None => {}
                _ => return Ok(response.map_into_left_body::<BoxBody>()),
            }
            let (req, http_response) = response.into_parts();
            let (mut head, body) = http_response.into_parts();
            let bytes = match actix_web::body::to_bytes(body).await {
                Ok(bytes) => bytes,
                Err(_) => {
                    let error_response = HttpResponse::InternalServerError().finish();
                    return Ok(
                        ServiceResponse::new(req, error_response).map_into_right_body::<B>()
                    );
                }
            };
            let rewritten = inject_integrity_markers(&bytes, &layer.markers, &opts);
            let headers = head.headers_mut();
            headers.remove(header::CONTENT_LENGTH);
            if let Ok(value) = header::HeaderValue::from_str(&rewritten.len().to_string()) {
                headers.insert(header::CONTENT_LENGTH, value);
            }
            headers.insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            let new_response = head.set_body(BoxBody::new(rewritten));
            Ok(ServiceResponse::new(req, new_response).map_into_right_body::<B>())
        })
    }
}
