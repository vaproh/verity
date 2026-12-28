mod common;

use common::{StubResponse, StubServer};
use std::time::{Duration, Instant};

use verity::{
    AdminClient, CreateDeviceRequest, Error, ADMIN_DEVICES_PATH, CODE_INVALID_CONFIG,
    CODE_INVALID_SERVER_RESPONSE, CODE_RATE_LIMITED, CODE_SERVER_UNREACHABLE,
};

const KEY: &str = "vak_secret_admin_key";

fn device_payload(overrides: serde_json::Value) -> serde_json::Value {
    let mut value = serde_json::json!({
        "id": "dev_1",
        "label": "Living room TV",
        "host": "media.example.com",
        "mode": "url",
        "credential": "https://media.example.com/d/vd_abc.def/",
        "created_at": "2026-01-01T00:00:00Z",
        "expires_at": "2026-04-01T00:00:00Z",
        "revoked_at": null,
        "last_seen_at": null
    });
    if let (Some(base), Some(extra)) = (value.as_object_mut(), overrides.as_object()) {
        for (key, item) in extra {
            base.insert(key.clone(), item.clone());
        }
    }
    value
}

#[test]
fn admin_client_validation_and_debug_redaction() {
    for (key, url) in [
        ("", "https://captcha.example.com"),
        ("   ", "https://captcha.example.com"),
        ("vak_abc", ""),
        ("vak_abc", "/api"),
        ("vak_abc", "ftp://captcha.example.com"),
        ("vak_abc", "https://"),
    ] {
        let error = AdminClient::new(key, url).unwrap_err();
        assert!(matches!(error, Error::InvalidConfig(_)));
        assert_eq!(error.code(), CODE_INVALID_CONFIG);
        assert_eq!(error.status_code(), 0);
    }
    assert_eq!(ADMIN_DEVICES_PATH, "/api/v1/admin/devices");
    let client = AdminClient::new(KEY, "https://captcha.example.com///").unwrap();
    assert_eq!(client.server_url(), "https://captcha.example.com");
    assert_eq!(client.timeout(), Duration::from_secs(5));
    let debug = format!("{client:?}");
    assert!(!debug.contains(KEY));
    let builder_debug = format!("{:?}", AdminClient::builder().api_key(KEY));
    assert!(!builder_debug.contains(KEY));
    let built = AdminClient::builder()
        .api_key(KEY)
        .server_url("http://127.0.0.1:8080")
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    assert_eq!(built.timeout(), Duration::from_secs(2));
    let defaulted = AdminClient::builder()
        .api_key(KEY)
        .server_url("http://127.0.0.1:8080")
        .timeout(Duration::ZERO)
        .build()
        .unwrap();
    assert_eq!(defaulted.timeout(), Duration::from_secs(5));
}

#[test]
fn list_devices_sends_bearer_and_parses_shapes() {
    let server = StubServer::start(|_| {
        StubResponse::json(
            200,
            serde_json::json!({
                "devices": [
                    device_payload(serde_json::json!({})),
                    device_payload(serde_json::json!({
                        "id": "dev_2",
                        "label": "Header box",
                        "mode": "header",
                        "credential": "vd_xyz.123",
                        "last_seen_at": "2026-01-02T00:00:00Z"
                    })),
                    device_payload(serde_json::json!({
                        "id": "dev_3",
                        "mode": "header",
                        "credential": "",
                        "revoked_at": "2026-01-03T00:00:00Z"
                    }))
                ]
            }),
        )
    });
    let client = AdminClient::new(KEY, format!("{}/", server.url)).unwrap();
    let devices = client.list_devices().unwrap();
    assert_eq!(devices.len(), 3);
    assert_eq!(devices[0].id, "dev_1");
    assert_eq!(devices[0].credential, devices[0].url);
    assert_eq!(devices[0].token, "vd_abc.def");
    assert_eq!(
        devices[0].created_at.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
    assert_eq!(devices[0].revoked_at, None);
    assert_eq!(devices[1].token, "vd_xyz.123");
    assert_eq!(devices[1].url, "");
    assert_eq!(
        devices[1].last_seen_at.as_deref(),
        Some("2026-01-02T00:00:00Z")
    );
    assert_eq!(devices[2].credential, "");
    assert_eq!(devices[2].url, "");
    assert_eq!(devices[2].token, "");
    assert_eq!(
        devices[2].revoked_at.as_deref(),
        Some("2026-01-03T00:00:00Z")
    );
    let debug = format!("{:?}", devices[0]);
    assert!(!debug.contains("vd_abc.def"));
    assert!(debug.contains("<redacted>"));

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/api/v1/admin/devices");
    assert_eq!(
        request.headers.get("authorization").map(String::as_str),
        Some("Bearer vak_secret_admin_key")
    );
    assert_eq!(
        request.headers.get("accept").map(String::as_str),
        Some("application/json")
    );
    assert!(request.headers.get("content-type").is_none());
}

#[test]
fn create_device_sends_fields_and_returns_device() {
    let server = StubServer::start(|_| {
        StubResponse::json(
            201,
            serde_json::json!({
                "device": device_payload(serde_json::json!({
                    "id": "dev_new",
                    "credential": "https://media.example.com/d/vd_new.tok/"
                }))
            }),
        )
    });
    let client = AdminClient::new(KEY, &server.url).unwrap();
    let request = CreateDeviceRequest::new("Living room TV", "media.example.com", "url", 90);
    let device = client.create_device(&request).unwrap();
    assert_eq!(device.id, "dev_new");
    assert_eq!(device.url, device.credential);
    assert_eq!(device.token, "vd_new.tok");

    let requests = server.requests();
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/api/v1/admin/devices");
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer vak_secret_admin_key")
    );
    assert_eq!(
        requests[0].headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        requests[0].json(),
        serde_json::json!({
            "label": "Living room TV",
            "host": "media.example.com",
            "mode": "url",
            "expires_days": 90
        })
    );
}

#[test]
fn revoke_device_uses_delete_and_escapes_id() {
    let server = StubServer::start(|_| {
        StubResponse::json(
            200,
            serde_json::json!({
                "device": device_payload(serde_json::json!({
                    "credential": "",
                    "revoked_at": "2026-01-03T00:00:00Z"
                }))
            }),
        )
    });
    let client = AdminClient::new(KEY, &server.url).unwrap();
    let device = client.revoke_device("dev/1").unwrap();
    assert_eq!(device.credential, "");
    assert_eq!(device.url, "");
    assert_eq!(device.token, "");
    assert_eq!(device.revoked_at.as_deref(), Some("2026-01-03T00:00:00Z"));
    let requests = server.requests();
    assert_eq!(requests[0].method, "DELETE");
    assert_eq!(requests[0].path, "/api/v1/admin/devices/dev%2F1");
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer vak_secret_admin_key")
    );
}

#[test]
fn admin_http_errors_map_consistently() {
    let cases: Vec<(u16, Vec<u8>, &str, u16)> = vec![
        (
            401,
            br#"{"error":{"code":"unauthorized","message":"invalid or revoked API key"}}"#.to_vec(),
            "unauthorized",
            401,
        ),
        (
            403,
            br#"{"error":{"code":"scope_forbidden","message":"admin API key scope does not allow device management"}}"#.to_vec(),
            "scope_forbidden",
            403,
        ),
        (
            404,
            br#"{"error":{"code":"not_found","message":"device not found"}}"#.to_vec(),
            "not_found",
            404,
        ),
        (
            422,
            br#"{"error":{"code":"validation_failed","message":"label must be between 1 and 64 characters"}}"#.to_vec(),
            "validation_failed",
            422,
        ),
        (
            429,
            br#"{"error":{"code":"rate_limited","message":"too many requests"}}"#.to_vec(),
            CODE_RATE_LIMITED,
            429,
        ),
        (
            503,
            br#"{"error":{"code":"devices_unavailable","message":"device enrollment requires gate.device_secret"}}"#.to_vec(),
            CODE_SERVER_UNREACHABLE,
            503,
        ),
        (
            404,
            b"not found".to_vec(),
            CODE_INVALID_SERVER_RESPONSE,
            404,
        ),
    ];
    for (status, body, want_code, want_status) in cases {
        let server = StubServer::start(move |_| StubResponse::raw(status, body.clone()));
        let client = AdminClient::new(KEY, &server.url).unwrap();
        let error = client.list_devices().unwrap_err();
        assert_eq!(error.code(), want_code, "status {status}");
        assert_eq!(error.status_code(), want_status);
        assert!(!error.to_string().contains(KEY));
    }
}

#[test]
fn admin_malformed_responses_and_closed_server() {
    for body in [
        b"not json".to_vec(),
        b"[]".to_vec(),
        b"{}".to_vec(),
        br#"{"devices":null}"#.to_vec(),
        br#"{"devices":"nope"}"#.to_vec(),
    ] {
        let server = StubServer::start(move |_| StubResponse::raw(200, body.clone()));
        let client = AdminClient::new(KEY, &server.url).unwrap();
        let error = client.list_devices().unwrap_err();
        assert!(matches!(error, Error::InvalidServerResponse { .. }));
        assert_eq!(error.code(), CODE_INVALID_SERVER_RESPONSE);
        assert_eq!(error.status_code(), 200);
    }
    for body in [
        b"{}".to_vec(),
        br#"{"device":null}"#.to_vec(),
        br#"{"device":"nope"}"#.to_vec(),
    ] {
        let server = StubServer::start(move |_| StubResponse::raw(201, body.clone()));
        let client = AdminClient::new(KEY, &server.url).unwrap();
        let error = client
            .create_device(&CreateDeviceRequest::new("x", "x.example", "url", 1))
            .unwrap_err();
        assert!(matches!(error, Error::InvalidServerResponse { .. }));
        assert_eq!(error.status_code(), 201);
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let client = AdminClient::new(KEY, url).unwrap();
    let error = client.list_devices().unwrap_err();
    assert!(matches!(
        error,
        Error::ServerUnreachable { status_code: 0, .. }
    ));
    assert_eq!(error.code(), CODE_SERVER_UNREACHABLE);
}

#[test]
fn admin_timeout() {
    let server = StubServer::start(|_| StubResponse::json(200, serde_json::json!({"devices": []})));
    server.set_delay(Duration::from_millis(800));
    let client = AdminClient::builder()
        .api_key(KEY)
        .server_url(&server.url)
        .timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let started = Instant::now();
    let error = client.list_devices().unwrap_err();
    assert!(matches!(
        error,
        Error::ServerUnreachable { status_code: 0, .. }
    ));
    assert_eq!(error.code(), CODE_SERVER_UNREACHABLE);
    assert!(started.elapsed() < Duration::from_secs(2));
}
