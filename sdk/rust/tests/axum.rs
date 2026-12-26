#![cfg(feature = "axum")]

mod common;

use axum::body::{to_bytes, Body};
use axum::extract::{Extension, Request};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use common::{standard_mock_verity, StubResponse, StubServer};
use tower::ServiceExt;
use verity::axum::VerityLayer;
use verity::{Client, SiteVerifyResponse};

fn client_for(server: &StubServer, action: Option<&str>, hostname: Option<&str>) -> Client {
    let mut builder = Client::builder()
        .secret_key("vsk_secret")
        .server_url(&server.url);
    if let Some(action) = action {
        builder = builder.action(action);
    }
    if let Some(hostname) = hostname {
        builder = builder.hostname(hostname);
    }
    builder.build().unwrap()
}

fn test_router(client: Client) -> Router {
    Router::new()
        .route(
            "/protected",
            post(
                |Extension(result): Extension<SiteVerifyResponse>, body: Body| async move {
                    let bytes = to_bytes(body, usize::MAX).await.unwrap();
                    format!("{}:{}", result.action, String::from_utf8_lossy(&bytes))
                },
            ),
        )
        .layer(VerityLayer::new(client))
}

async fn body_json(response: Response) -> serde_json::Value {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn body_text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn axum_allows_and_preserves_json_body_and_extensions() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test_router(client_for(&server, Some("signup"), None));
    let body = r#"{"email":"a@b.c"}"#;
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header(header::CONTENT_TYPE, "application/json")
        .header("X-Verity-Token", "vfy_good")
        .body(Body::from(body))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await, format!("signup:{body}"));
}

#[tokio::test]
async fn axum_missing_token_returns_403_json_without_calling_siteverify() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test_router(client_for(&server, Some("signup"), None));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"a":1}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        body_json(response).await,
        serde_json::json!({"error": {"code": "missing_token", "message": "missing verification token"}})
    );
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn axum_action_and_hostname_mismatch() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "login", "vsk_secret", None);
    let app = test_router(client_for(&server, Some("signup"), None));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_good")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "action_mismatch");

    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test_router(client_for(&server, Some("signup"), Some("expected.example.com")));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_good")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "hostname_mismatch");

    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test_router(client_for(&server, Some("signup"), Some("app.example.com")));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_good")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn axum_token_failures_and_server_errors() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test_router(client_for(&server, None, None));
    for (token, want_code) in [
        ("vfy_bad", "invalid_token"),
        ("vfy_used", "token_expired_or_used"),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/protected")
            .header("X-Verity-Token", token)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_json(response).await["error"]["code"], want_code);
    }

    standard_mock_verity(&server, "signup", "vsk_secret", Some("203.0.113.5"));
    let app = test_router(client_for(&server, Some("signup"), None));
    let mut request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_good")
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [203, 0, 113, 5],
            5555,
        ))));
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let requests = server.requests();
    let request_json = &requests.last().unwrap().json();
    assert_eq!(request_json["remoteip"], "203.0.113.5");

    // Force a 500 to check fail-closed mapping.
    server.set_responder(|_| StubResponse::raw(500, b"boom".to_vec()));
    let app = test_router(client_for(&server, None, None));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_good")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(body_json(response).await["error"]["code"], "server_unreachable");
}

#[tokio::test]
async fn axum_form_tokens_and_oversized_fail_closed() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test_router(client_for(&server, Some("signup"), None));
    let form = "verity_token=vfy_good&email=a%40b.c";
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await, format!("signup:{form}"));

    let before = server.requests().len();
    let big = format!("verity_token=vfy_good&pad={}", "a".repeat((1 << 20) + 10));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(big))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "missing_token");
    assert_eq!(server.requests().len(), before);

    // JSON body with query token is not parsed.
    let request = Request::builder()
        .method("POST")
        .uri("/protected?verity_token=vfy_good")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"verity_token":"vfy_good"}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "missing_token");
}

#[tokio::test]
async fn axum_custom_token_field_and_error_handler() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let client = client_for(&server, Some("signup"), None);
    let layer = VerityLayer::new(client)
        .token_field("captcha")
        .on_error(|error| {
            Response::builder()
                .status(StatusCode::IM_A_TEAPOT)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(format!("custom:{}", error.code())))
                .unwrap()
        });
    let app = Router::new()
        .route(
            "/protected",
            post(|Extension(result): Extension<SiteVerifyResponse>| async move { result.action }),
        )
        .layer(layer);
    let request = Request::builder()
        .method("POST")
        .uri("/protected?captcha=vfy_good")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await, "signup");

    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_used")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(body_text(response).await, "custom:token_expired_or_used");
}

#[tokio::test(flavor = "current_thread")]
async fn axum_offloads_blocking_siteverify() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    server.set_delay(std::time::Duration::from_millis(300));
    let app = test_router(client_for(&server, Some("signup"), None));
    let make_request = || {
        Request::builder()
            .method("POST")
            .uri("/protected")
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Verity-Token", "vfy_good")
            .body(Body::empty())
            .unwrap()
    };
    let started = std::time::Instant::now();
    let (first, second) = tokio::join!(
        app.clone().oneshot(make_request()),
        app.clone().oneshot(make_request())
    );
    let elapsed = started.elapsed();
    assert_eq!(first.unwrap().status(), StatusCode::OK);
    assert_eq!(second.unwrap().status(), StatusCode::OK);
    assert!(
        elapsed < std::time::Duration::from_millis(550),
        "elapsed {elapsed:?}"
    );
}


#[tokio::test]
async fn axum_sends_action_and_enforces_assurance_and_limited_access() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test_router(client_for(&server, Some("signup"), None));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_good")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(server.requests().last().unwrap().json()["action"], "signup");

    let app = test_router(client_for(&server, Some("signup"), None));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_limited")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(response).await["error"]["code"],
        "limited_access"
    );

    let app = test_router(client_for(&server, Some("signup"), None));
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_superadmin")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "limited_access");

    let layer = VerityLayer::new(client_for(&server, Some("signup"), None))
        .allow_limited(true);
    let router = Router::new()
        .route(
            "/protected",
            post(|Extension(result): Extension<SiteVerifyResponse>| async move {
                format!("{}:{}", result.action, result.access)
            }),
        )
        .layer(layer);
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_limited")
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await, "signup:limited");

    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_superadmin")
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "limited_access");

    let layer = VerityLayer::new(client_for(&server, Some("signup"), None))
        .allow_limited(true)
        .require_assurance(2);
    let router = Router::new()
        .route(
            "/protected",
            post(|Extension(result): Extension<SiteVerifyResponse>| async move { result.action }),
        )
        .layer(layer);
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_limited")
        .body(Body::empty())
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(response).await["error"]["code"],
        "insufficient_assurance"
    );

    let layer = VerityLayer::new(client_for(&server, Some("signup"), None))
        .require_assurance(3);
    let router = Router::new()
        .route(
            "/protected",
            post(|Extension(result): Extension<SiteVerifyResponse>| async move { result.action }),
        )
        .layer(layer);
    let request = Request::builder()
        .method("POST")
        .uri("/protected")
        .header("X-Verity-Token", "vfy_good")
        .body(Body::empty())
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(response).await["error"]["code"],
        "insufficient_assurance"
    );
}
