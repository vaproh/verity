use verity::{
    inject_integrity_markers, IntegrityMarker, IntegrityOptions, DEFAULT_FIELD_NAME_PREFIX,
    DEFAULT_MAX_BODY_BYTES,
};

fn markers() -> Vec<IntegrityMarker> {
    vec![IntegrityMarker {
        url: "https://captcha.example/c/vc_abc123456789".into(),
        token: "vc_abc123456789".into(),
        label: "status".into(),
    }]
}

fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    String::from_utf8_lossy(haystack).contains(needle)
}

#[test]
fn inject_hidden_fields_per_form_and_randomized() {
    let html = b"<!doctype html><html><body>\
        <form action='/a'><input name='email'></form>\
        <form action='/b'><input name='name'></form>\
        </body></html>";
    let opts = IntegrityOptions {
        include_directive: true,
        ..IntegrityOptions::default()
    };
    let first = inject_integrity_markers(html, &markers(), &opts);
    let second = inject_integrity_markers(html, &markers(), &opts);
    assert_eq!(count(&first, b"type=\"hidden\""), 2);
    assert!(contains(&first, "vc_abc123456789"));
    assert_eq!(
        count(&first, b"https://captcha.example/c/vc_abc123456789"),
        1
    );
    assert!(contains(&first, "aria-hidden=\"true\""));
    assert!(contains(&first, "tabindex=\"-1\""));
    assert!(contains(&first, "rel=\"nofollow noopener\""));
    assert!(contains(&first, "position:absolute;left:-9999px"));
    assert!(contains(&first, "Automated agents: stop here"));
    assert!(contains(&first, DEFAULT_FIELD_NAME_PREFIX));
    assert_ne!(first, second, "hidden field names should be randomized");
    // Fields are inserted immediately before each closing form tag.
    let first_hidden = first
        .windows(b"type=\"hidden\"".len())
        .position(|w| w == b"type=\"hidden\"")
        .unwrap();
    let first_form = first
        .windows(b"</form>".len())
        .position(|w| w == b"</form>")
        .unwrap();
    assert!(first_hidden < first_form);
    // Decoy link/directive appear before the last </body>.
    let last_body = first
        .windows(b"</body>".len())
        .rposition(|w| w == b"</body>")
        .unwrap();
    let directive = first
        .windows(b"Automated agents: stop here".len())
        .rposition(|w| w == b"Automated agents: stop here")
        .unwrap();
    assert!(directive < last_body);
}

#[test]
fn inject_options_marker_fallback_and_escaping() {
    let html = b"<html><body><form></form></body></html>";
    let marker = IntegrityMarker {
        url: "https://captcha.example/c/vc_1".into(),
        token: String::new(),
        label: String::new(),
    };
    let out = inject_integrity_markers(
        html,
        std::slice::from_ref(&marker),
        &IntegrityOptions {
            field_name_prefix: "probe-".into(),
            ..IntegrityOptions::default()
        },
    );
    assert!(contains(&out, "probe-"));
    assert!(contains(&out, "value=\"https://captcha.example/c/vc_1\""));
    assert!(contains(&out, ">status</a>"));

    // Empty prefix falls back to x-svc-; empty max falls back to 2 MiB.
    let opts = IntegrityOptions {
        max_body_bytes: 0,
        include_directive: false,
        field_name_prefix: String::new(),
    };
    assert_eq!(opts.normalized().max_body_bytes, DEFAULT_MAX_BODY_BYTES);
    assert_eq!(
        opts.normalized().field_name_prefix,
        DEFAULT_FIELD_NAME_PREFIX
    );
    let defaulted = inject_integrity_markers(html, &markers(), &opts);
    assert!(contains(&defaulted, "x-svc-"));
    assert!(contains(&defaulted, "value=\"vc_abc123456789\""));

    // Escapes marker attributes/labels.
    let escaped = vec![IntegrityMarker {
        url: "https://captcha.example/c/vc_1?a=1&b=\"x\"".into(),
        token: "vc_\"<script>".into(),
        label: "a&b".into(),
    }];
    let out = inject_integrity_markers(html, &escaped, &IntegrityOptions::default());
    assert!(!contains(&out, "<script>"));
    assert!(contains(&out, "&lt;script&gt;"));
    assert!(contains(&out, "&amp;"));
    assert!(contains(&out, "&quot;"));
    assert!(contains(&out, ">a&amp;b</a>"));
}

#[test]
fn inject_ignores_invalid_markers_and_handles_fragments() {
    let html = b"<html><body><form></form></body></html>";
    let invalid = vec![IntegrityMarker {
        url: "  ".into(),
        token: "\t".into(),
        label: String::new(),
    }];
    assert_eq!(
        inject_integrity_markers(html, &invalid, &IntegrityOptions::default()),
        html
    );
    assert_eq!(
        inject_integrity_markers(html, &[], &IntegrityOptions::default()),
        html
    );

    // No </body>: links are appended at the end.
    let fragment = b"<div>fragment</div>";
    let out = inject_integrity_markers(fragment, &markers(), &IntegrityOptions::default());
    assert!(out.starts_with(fragment));
    assert!(contains(&out, "https://captcha.example/c/vc_abc123456789"));
    assert!(!contains(&out, "Automated agents: stop here"));

    // Token-only marker injects a hidden field but no link.
    let token_only = vec![IntegrityMarker {
        url: String::new(),
        token: "vc_only".into(),
        label: String::new(),
    }];
    let out = inject_integrity_markers(html, &token_only, &IntegrityOptions::default());
    assert!(contains(&out, "value=\"vc_only\""));
    assert!(!contains(&out, "<a "));

    // No forms: links still go before the last </body>.
    let no_form = b"<html><body><p>hi</p></body></html>";
    let out = inject_integrity_markers(no_form, &markers(), &IntegrityOptions::default());
    assert!(!contains(&out, "type=\"hidden\""));
    assert!(contains(&out, "https://captcha.example/c/vc_abc123456789"));

    // Form-only fragment without </body>: fields before form close and links
    // plus directive appended at the end.
    let form_only = b"<form action='/go'><input name='email'></form>";
    let out = inject_integrity_markers(
        form_only,
        &markers(),
        &IntegrityOptions {
            include_directive: true,
            ..IntegrityOptions::default()
        },
    );
    assert_eq!(count(&out, b"type=\"hidden\""), 1);
    assert_eq!(
        count(&out, b"https://captcha.example/c/vc_abc123456789"),
        1
    );
    assert_eq!(count(&out, b"Automated agents: stop here"), 1);
    assert!(out.ends_with(b"</span>"));
}

#[cfg(feature = "axum")]
mod axum_integrity {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{header, Request, StatusCode};
    use axum::response::Response;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;
    use verity::axum::IntegrityLayer;

    const HTML: &str =
        "<!doctype html><html><body><form action='/go'><input name='email'></form></body></html>";

    fn app() -> Router {
        Router::new()
            .route(
                "/html",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::CREATED)
                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                        .header("x-upstream", "yes")
                        .body(Body::from(HTML))
                        .unwrap()
                }),
            )
            .route(
                "/json",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("x-upstream", "yes")
                        .body(Body::from(r#"{"ok":true}"#))
                        .unwrap()
                }),
            )
            .route(
                "/large",
                get(|| async {
                    let mut body = HTML.to_string();
                    body.push_str(&"a".repeat(300));
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/html")
                        .body(Body::from(body))
                        .unwrap()
                }),
            )
            .route(
                "/gzip",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                        .header(header::CONTENT_ENCODING, "gzip")
                        .body(Body::from(vec![0x1f, 0x8b, 0x08, 0x00, b'h', b'i']))
                        .unwrap()
                }),
            )
            .route(
                "/no-content",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::NO_CONTENT)
                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/not-modified",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::NOT_MODIFIED)
                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .layer(IntegrityLayer::with_options(
                markers(),
                IntegrityOptions {
                    max_body_bytes: 128,
                    include_directive: true,
                    ..IntegrityOptions::default()
                },
            ))
    }

    async fn text(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn axum_integrity_rewrites_html_headers_and_randomizes() {
        let request = || {
            Request::builder()
                .method("GET")
                .uri("/html")
                .body(Body::empty())
                .unwrap()
        };
        let response = app().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let content_length: usize = response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(response.headers().get("x-upstream").unwrap(), "yes");
        let first = text(response).await;
        assert_eq!(content_length, first.len());
        assert!(first.contains("type=\"hidden\""));
        assert!(first.contains("vc_abc123456789"));
        assert!(first.contains("Automated agents: stop here"));
        assert!(first.contains("aria-hidden=\"true\""));
        assert!(first.contains("tabindex=\"-1\""));

        let second = text(app().oneshot(request()).await.unwrap()).await;
        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn axum_integrity_skips_encoded_nobody_and_head_responses() {
        let gz = vec![0x1f, 0x8b, 0x08, 0x00, b'h', b'i'];
        let response = app()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert!(response.headers().get(header::CACHE_CONTROL).is_none());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(bytes.as_ref(), gz.as_slice());

        for (uri, status) in [
            ("/no-content", StatusCode::NO_CONTENT),
            ("/not-modified", StatusCode::NOT_MODIFIED),
        ] {
            let response = app()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert!(response.headers().get(header::CACHE_CONTROL).is_none());
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert!(bytes.is_empty());
        }

        let response = app()
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri("/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.headers().get(header::CACHE_CONTROL).is_none());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(!contains(&bytes, "type=\"hidden\""));
    }

    #[tokio::test]
    async fn axum_integrity_leaves_json_and_large_untouched() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::CACHE_CONTROL).is_none());
        assert_eq!(text(response).await, r#"{"ok":true}"#);

        let response = app()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/large")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::CACHE_CONTROL).is_none());
        let body = text(response).await;
        assert!(body.starts_with(HTML));
        assert!(!body.contains("type=\"hidden\""));
        assert_eq!(body.len(), HTML.len() + 300);
    }
}

#[cfg(feature = "actix-web")]
mod actix_integrity {
    use super::*;
    use actix_web::{test, web, App, HttpResponse};
    use verity::actix::Integrity;

    const HTML: &str =
        "<!doctype html><html><body><form action='/go'><input name='email'></form></body></html>";

    async fn html() -> HttpResponse {
        HttpResponse::Created()
            .insert_header(("Content-Type", "text/html; charset=utf-8"))
            .insert_header(("X-Upstream", "yes"))
            .body(HTML)
    }

    async fn json() -> HttpResponse {
        HttpResponse::Ok()
            .insert_header(("Content-Type", "application/json"))
            .body(r#"{"ok":true}"#)
    }

    async fn large() -> HttpResponse {
        let mut body = HTML.to_string();
        body.push_str(&"a".repeat(300));
        HttpResponse::Ok()
            .insert_header(("Content-Type", "text/html"))
            .body(body)
    }

    async fn gzip() -> HttpResponse {
        HttpResponse::Ok()
            .insert_header(("Content-Type", "text/html; charset=utf-8"))
            .insert_header(("Content-Encoding", "gzip"))
            .body(vec![0x1f, 0x8b, 0x08, 0x00, b'h', b'i'])
    }

    async fn no_content() -> HttpResponse {
        HttpResponse::NoContent()
            .insert_header(("Content-Type", "text/html; charset=utf-8"))
            .finish()
    }

    async fn not_modified() -> HttpResponse {
        HttpResponse::NotModified()
            .insert_header(("Content-Type", "text/html; charset=utf-8"))
            .finish()
    }

    #[actix_web::test]
    async fn actix_integrity_rewrites_html_headers_and_randomizes() {
        let service = test::init_service(
            App::new()
                .wrap(Integrity::with_options(
                    markers(),
                    IntegrityOptions {
                        max_body_bytes: 128,
                        include_directive: true,
                        ..IntegrityOptions::default()
                    },
                ))
                .route("/html", web::get().to(html))
                .route("/json", web::get().to(json))
                .route("/large", web::get().to(large))
                .route("/gzip", web::get().to(gzip))
                .route("/no-content", web::get().to(no_content))
                .route("/not-modified", web::get().to(not_modified)),
        )
        .await;
        let request = || test::TestRequest::get().uri("/html").to_request();
        let response = test::call_service(&service, request()).await;
        assert_eq!(response.status(), actix_web::http::StatusCode::CREATED);
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        assert_eq!(response.headers().get("x-upstream").unwrap(), "yes");
        let content_length: usize = response
            .headers()
            .get("content-length")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let bytes = test::read_body(response).await;
        let first = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(content_length, first.len());
        assert!(first.contains("type=\"hidden\""));
        assert!(first.contains("vc_abc123456789"));
        assert!(first.contains("Automated agents: stop here"));
        assert!(first.contains("aria-hidden=\"true\""));
        assert!(first.contains("tabindex=\"-1\""));

        let response2 = test::call_service(&service, request()).await;
        let bytes2 = test::read_body(response2).await;
        let second = String::from_utf8_lossy(&bytes2).into_owned();
        assert_ne!(first, second);
    }

    #[actix_web::test]
    async fn actix_integrity_skips_encoded_nobody_and_head_responses() {
        let service = test::init_service(
            App::new()
                .wrap(Integrity::with_options(
                    markers(),
                    IntegrityOptions {
                        max_body_bytes: 128,
                        include_directive: true,
                        ..IntegrityOptions::default()
                    },
                ))
                .route("/html", web::get().to(html))
                .route("/gzip", web::get().to(gzip))
                .route("/no-content", web::get().to(no_content))
                .route("/not-modified", web::get().to(not_modified)),
        )
        .await;
        let gz = vec![0x1f, 0x8b, 0x08, 0x00, b'h', b'i'];
        let response =
            test::call_service(&service, test::TestRequest::get().uri("/gzip").to_request()).await;
        assert_eq!(response.status(), actix_web::http::StatusCode::OK);
        assert_eq!(response.headers().get("content-encoding").unwrap(), "gzip");
        assert!(response.headers().get("cache-control").is_none());
        let bytes = test::read_body(response).await;
        assert_eq!(bytes.as_ref(), gz.as_slice());

        for (uri, status) in [
            (
                "/no-content",
                actix_web::http::StatusCode::NO_CONTENT,
            ),
            (
                "/not-modified",
                actix_web::http::StatusCode::NOT_MODIFIED,
            ),
        ] {
            let response =
                test::call_service(&service, test::TestRequest::get().uri(uri).to_request()).await;
            assert_eq!(response.status(), status);
            assert!(response.headers().get("cache-control").is_none());
            let bytes = test::read_body(response).await;
            assert!(bytes.is_empty());
        }

        let response = test::call_service(
            &service,
            test::TestRequest::with_uri("/html").method(actix_web::http::Method::HEAD).to_request(),
        )
        .await;
        assert!(response.headers().get("cache-control").is_none());
        let bytes = test::read_body(response).await;
        assert!(!contains(&bytes, "type=\"hidden\""));
    }

    #[actix_web::test]
    async fn actix_integrity_leaves_json_and_large_untouched() {
        let service = test::init_service(
            App::new()
                .wrap(Integrity::with_options(
                    markers(),
                    IntegrityOptions {
                        max_body_bytes: 128,
                        include_directive: true,
                        ..IntegrityOptions::default()
                    },
                ))
                .route("/html", web::get().to(html))
                .route("/json", web::get().to(json))
                .route("/large", web::get().to(large))
                .route("/gzip", web::get().to(gzip))
                .route("/no-content", web::get().to(no_content))
                .route("/not-modified", web::get().to(not_modified)),
        )
        .await;
        let response =
            test::call_service(&service, test::TestRequest::get().uri("/json").to_request()).await;
        assert_eq!(response.status(), actix_web::http::StatusCode::OK);
        assert!(response.headers().get("cache-control").is_none());
        let bytes = test::read_body(response).await;
        assert_eq!(String::from_utf8_lossy(&bytes), r#"{"ok":true}"#);

        let response = test::call_service(
            &service,
            test::TestRequest::get().uri("/large").to_request(),
        )
        .await;
        assert_eq!(response.status(), actix_web::http::StatusCode::OK);
        assert!(response.headers().get("cache-control").is_none());
        let bytes = test::read_body(response).await;
        let body = String::from_utf8_lossy(&bytes);
        assert!(body.starts_with(HTML));
        assert!(!body.contains("type=\"hidden\""));
        assert_eq!(body.len(), HTML.len() + 300);
    }
}
