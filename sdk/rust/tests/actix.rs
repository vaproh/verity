#![cfg(feature = "actix-web")]

mod common;

use actix_web::http::StatusCode;
use actix_web::{test, web, App, HttpMessage, HttpRequest, HttpResponse};
use common::{standard_mock_verity, StubResponse, StubServer};
use verity::actix::Verity;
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

async fn protected(req: HttpRequest, body: web::Bytes) -> HttpResponse {
    let result = req.extensions().get::<SiteVerifyResponse>().cloned();
    let action = result.map(|value| value.action).unwrap_or_default();
    HttpResponse::Ok().body(format!(
        "{}:{}",
        action,
        String::from_utf8_lossy(&body)
    ))
}

#[actix_web::test]
async fn actix_allows_json_body_and_extensions() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(&server, Some("signup"), None)))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let body = r#"{"email":"a@b.c"}"#;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("Content-Type", "application/json"))
        .insert_header(("X-Verity-Token", "vfy_good"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = test::read_body(resp).await;
    assert_eq!(String::from_utf8_lossy(&bytes), format!("signup:{body}"));
}

#[actix_web::test]
async fn actix_missing_token_returns_403_json() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(&server, Some("signup"), None)))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("Content-Type", "application/json"))
        .set_payload(r#"{"a":1}"#)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/json"
    );
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    let bytes = test::read_body(resp).await;
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        payload,
        serde_json::json!({"error": {"code": "missing_token", "message": "missing verification token"}})
    );
    assert!(server.requests().is_empty());
}

#[actix_web::test]
async fn actix_action_hostname_and_form_tokens() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "login", "vsk_secret", None);
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(&server, Some("signup"), None)))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_good"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = test::read_body(resp).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
        "action_mismatch"
    );

    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(
                &server,
                Some("signup"),
                Some("expected.example.com"),
            )))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_good"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = test::read_body(resp).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
        "hostname_mismatch"
    );

    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(
                &server,
                Some("signup"),
                Some("app.example.com"),
            )))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let form = "verity_token=vfy_good&email=a%40b.c";
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = test::read_body(resp).await;
    assert_eq!(String::from_utf8_lossy(&bytes), format!("signup:{form}"));
}

#[actix_web::test]
async fn actix_oversized_form_json_query_and_custom_handler() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(&server, Some("signup"), None)))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let before = server.requests().len();
    let big = format!("verity_token=vfy_good&pad={}", "a".repeat((1 << 20) + 10));
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(big)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = test::read_body(resp).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
        "missing_token"
    );
    assert_eq!(server.requests().len(), before);

    let req = test::TestRequest::post()
        .uri("/protected?verity_token=vfy_good")
        .insert_header(("Content-Type", "application/json"))
        .set_payload(r#"{"verity_token":"vfy_good"}"#)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let custom = test::init_service(
        App::new()
            .wrap(
                Verity::new(client_for(&server, Some("signup"), None))
                    .token_field("captcha")
                    .on_error(|error| {
                        HttpResponse::build(StatusCode::IM_A_TEAPOT)
                            .content_type("text/plain")
                            .body(format!("custom:{}", error.code()))
                    }),
            )
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected?captcha=vfy_good")
        .to_request();
    let resp = test::call_service(&custom, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_used"))
        .to_request();
    let resp = test::call_service(&custom, req).await;
    assert_eq!(resp.status(), StatusCode::IM_A_TEAPOT);
    let bytes = test::read_body(resp).await;
    assert_eq!(String::from_utf8_lossy(&bytes), "custom:token_expired_or_used");
}

#[actix_web::test]
async fn actix_token_failures_and_server_errors() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(&server, None, None)))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    for (token, want_code) in [
        ("vfy_bad", "invalid_token"),
        ("vfy_used", "token_expired_or_used"),
    ] {
        let req = test::TestRequest::post()
            .uri("/protected")
            .insert_header(("X-Verity-Token", token))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = test::read_body(resp).await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
            want_code
        );
    }

    server.set_responder(|_| StubResponse::raw(500, b"boom".to_vec()));
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_good"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let bytes = test::read_body(resp).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
        "server_unreachable"
    );
}

#[actix_web::test]
async fn actix_offloads_blocking_siteverify() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    server.set_delay(std::time::Duration::from_millis(300));
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(&server, Some("signup"), None)))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let make_request = || {
        test::TestRequest::post()
            .uri("/protected")
            .insert_header(("X-Verity-Token", "vfy_good"))
            .to_request()
    };
    let started = std::time::Instant::now();
    let (first, second) = futures_util::future::join(
        test::call_service(&app, make_request()),
        test::call_service(&app, make_request()),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);
    assert!(
        elapsed < std::time::Duration::from_millis(550),
        "elapsed {elapsed:?}"
    );
}


#[actix_web::test]
async fn actix_sends_action_and_enforces_assurance_and_limited_access() {
    let server = StubServer::start(|_| StubResponse::raw(500, b"unset".to_vec()));
    standard_mock_verity(&server, "signup", "vsk_secret", None);
    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(&server, Some("signup"), None)))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_good"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(server.requests().last().unwrap().json()["action"], "signup");

    let app = test::init_service(
        App::new()
            .wrap(Verity::new(client_for(&server, Some("signup"), None)))
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_limited"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = test::read_body(resp).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
        "limited_access"
    );

    let app = test::init_service(
        App::new()
            .wrap(
                Verity::new(client_for(&server, Some("signup"), None))
                    .allow_limited(true),
            )
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_limited"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_superadmin"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = test::read_body(resp).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
        "limited_access"
    );

    let app = test::init_service(
        App::new()
            .wrap(
                Verity::new(client_for(&server, Some("signup"), None))
                    .allow_limited(true)
                    .require_assurance(2),
            )
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_limited"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = test::read_body(resp).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
        "insufficient_assurance"
    );

    let app = test::init_service(
        App::new()
            .wrap(
                Verity::new(client_for(&server, Some("signup"), None))
                    .require_assurance(3),
            )
            .route("/protected", web::post().to(protected)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/protected")
        .insert_header(("X-Verity-Token", "vfy_good"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = test::read_body(resp).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["code"],
        "insufficient_assurance"
    );
}
