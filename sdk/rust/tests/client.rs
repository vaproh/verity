mod common;

use common::{StubResponse, StubServer};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use verity::{
    check_response_with_options, AgentInfo, Client, Error, SiteVerifyResponse,
    CODE_ACTION_MISMATCH, CODE_INSUFFICIENT_ASSURANCE, CODE_INVALID_SECRET,
    CODE_INVALID_SERVER_RESPONSE, CODE_INVALID_TOKEN, CODE_IP_MISMATCH, CODE_LIMITED_ACCESS,
    CODE_MISSING_REMOTE_IP, CODE_MISSING_TOKEN, CODE_RATE_LIMITED, CODE_SERVER_UNREACHABLE,
    CODE_TOKEN_EXPIRED_OR_USED, CODE_VERIFICATION_FAILED,
};

fn success_body(action: &str) -> serde_json::Value {
    serde_json::json!({
        "success": true,
        "sitekey": "pub_123",
        "action": action,
        "hostname": "app.example.com",
        "challenge_ts": "2026-01-01T00:00:05Z",
        "challenge_type": "image",
        "error-codes": []
    })
}

#[test]
fn siteverify_success_payload_and_response() {
    let server = StubServer::start(|_| StubResponse::json(200, success_body("signup")));
    let client = Client::new("vsk_secret", format!("{}/", server.url)).unwrap();
    let response = client.siteverify("vfy_token", None).unwrap();
    assert!(response.success);
    assert!(response.is_success());
    assert_eq!(response.sitekey, "pub_123");
    assert_eq!(response.action, "signup");
    assert_eq!(response.hostname, "app.example.com");
    assert_eq!(response.challenge_type, "image");
    assert_eq!(
        response.challenge_ts.as_deref(),
        Some("2026-01-01T00:00:05Z")
    );
    assert!(response.error_codes.is_empty());
    assert!(response.to_error().is_none());

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/api/v1/siteverify");
    assert_eq!(
        request.headers.get("accept").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        request.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        request.json(),
        serde_json::json!({"secret": "vsk_secret", "response": "vfy_token"})
    );
}

#[test]
fn siteverify_sends_remote_ip_and_omits_empty() {
    let server = StubServer::start(|_| StubResponse::json(200, success_body("signup")));
    let client = Client::new("vsk_secret", &server.url).unwrap();
    client.siteverify("vfy_token", Some("203.0.113.10")).unwrap();
    client.siteverify("vfy_token", Some("")).unwrap();
    let requests = server.requests();
    assert_eq!(requests[0].json()["remoteip"], "203.0.113.10");
    assert!(requests[1].json().get("remoteip").is_none());
}

#[test]
fn siteverify_maps_error_codes() {
    let cases = [
        ("missing-input-secret", CODE_INVALID_SECRET),
        ("invalid-input-secret", CODE_INVALID_SECRET),
        ("missing-input-response", CODE_MISSING_TOKEN),
        ("invalid-input-response", CODE_INVALID_TOKEN),
        ("timeout-or-duplicate", CODE_TOKEN_EXPIRED_OR_USED),
        ("action-mismatch", CODE_ACTION_MISMATCH),
        ("ip-mismatch", CODE_IP_MISMATCH),
        ("missing-input-remoteip", CODE_MISSING_REMOTE_IP),
        ("something-else", CODE_VERIFICATION_FAILED),
    ];
    for (server_code, want_code) in cases {
        let server = StubServer::start(move |_| {
            StubResponse::json(
                200,
                serde_json::json!({"success": false, "error-codes": [server_code]}),
            )
        });
        let client = Client::new("vsk_secret", &server.url).unwrap();
        let response = client.siteverify("vfy_token", None).unwrap();
        assert!(!response.is_success());
        assert_eq!(response.error_codes, vec![server_code.to_string()]);
        let error = response.to_error().unwrap();
        assert_eq!(error.code(), want_code);
        assert_eq!(error.status_code(), 200);
        assert_eq!(error.error_codes(), &[server_code.to_string()]);
        assert!(matches!(error, Error::Verification { .. }));
    }
}

#[test]
fn siteverify_no_error_codes_maps_to_verification_failed() {
    let server = StubServer::start(|_| {
        StubResponse::json(200, serde_json::json!({"success": false}))
    });
    let client = Client::new("vsk_secret", &server.url).unwrap();
    let response = client.siteverify("vfy_token", None).unwrap();
    assert!(!response.success);
    let error = response.to_error().unwrap();
    assert_eq!(error.code(), CODE_VERIFICATION_FAILED);
    assert!(error.message().contains("verification failed"));
}

#[test]
fn siteverify_http_errors() {
    let cases: Vec<(u16, Vec<u8>, &str, &str, u16)> = vec![
        (500, b"internal error".to_vec(), CODE_SERVER_UNREACHABLE, "", 500),
        (
            503,
            br#"{"error":{"code":"internal_error","message":"db down"}}"#.to_vec(),
            CODE_SERVER_UNREACHABLE,
            "",
            503,
        ),
        (
            429,
            br#"{"error":{"code":"rate_limited","message":"slow down"}}"#.to_vec(),
            CODE_RATE_LIMITED,
            "slow down",
            429,
        ),
        (429, b"slow down".to_vec(), CODE_RATE_LIMITED, "rate limited", 429),
        (
            400,
            br#"{"error":{"code":"invalid_request","message":"bad field"}}"#.to_vec(),
            "invalid_request",
            "bad field",
            400,
        ),
        (
            404,
            b"not found".to_vec(),
            CODE_INVALID_SERVER_RESPONSE,
            "",
            404,
        ),
    ];
    for (status, body, want_code, want_message, want_status) in cases {
        let server = StubServer::start(move |_| StubResponse::raw(status, body.clone()));
        let client = Client::new("vsk_secret", &server.url).unwrap();
        let error = client.siteverify("vfy_token", None).unwrap_err();
        assert_eq!(error.code(), want_code, "status {status}");
        assert_eq!(error.status_code(), want_status);
        if !want_message.is_empty() {
            assert_eq!(error.message(), want_message);
        }
    }
}

#[test]
fn siteverify_malformed_json() {
    for body in [
        b"not json".to_vec(),
        br#"{"success":"#.to_vec(),
        b"[]".to_vec(),
        br#"{"success":"yes"}"#.to_vec(),
    ] {
        let server = StubServer::start(move |_| StubResponse::raw(200, body.clone()));
        let client = Client::new("vsk_secret", &server.url).unwrap();
        let error = client.siteverify("vfy_token", None).unwrap_err();
        assert!(matches!(error, Error::InvalidServerResponse { .. }));
        assert_eq!(error.code(), CODE_INVALID_SERVER_RESPONSE);
        assert_eq!(error.status_code(), 200);
    }
}

#[test]
fn siteverify_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let client = Client::new("vsk_secret", url).unwrap();
    let error = client.siteverify("vfy_token", None).unwrap_err();
    assert!(matches!(error, Error::ServerUnreachable { status_code: 0, .. }));
    assert_eq!(error.code(), CODE_SERVER_UNREACHABLE);
}

#[test]
fn siteverify_timeout() {
    let server = StubServer::start(|_| StubResponse::json(200, success_body("signup")));
    server.set_delay(Duration::from_millis(800));
    let client = Client::builder()
        .secret_key("vsk_secret")
        .server_url(&server.url)
        .timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let started = Instant::now();
    let error = client.siteverify("vfy_token", None).unwrap_err();
    assert!(matches!(error, Error::ServerUnreachable { status_code: 0, .. }));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn siteverify_concurrent() {
    let server = StubServer::start(|_| StubResponse::json(200, success_body("signup")));
    let client = Client::new("vsk_secret", &server.url).unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let client = client.clone();
        handles.push(thread::spawn(move || {
            let response = client.siteverify("vfy_token", Some("203.0.113.1")).unwrap();
            assert!(response.success);
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(server.requests().len(), 8);
}

#[test]
fn response_deserializes_minimal_failure() {
    let response: SiteVerifyResponse = serde_json::from_str(r#"{"success":false}"#).unwrap();
    assert!(!response.success);
    assert!(response.error_codes.is_empty());
}


#[test]
fn siteverify_with_action_sends_action_and_omits_empty() {
    let server = StubServer::start(|_| StubResponse::json(200, success_body("signup")));
    let client = Client::builder()
        .secret_key("vsk_secret")
        .server_url(&server.url)
        .action("signup")
        .build()
        .unwrap();
    client.siteverify("vfy_token", None).unwrap();
    client
        .siteverify_with_action("vfy_token", None, "login")
        .unwrap();
    client.siteverify_with_action("vfy_token", None, "").unwrap();
    let requests = server.requests();
    assert_eq!(requests[0].json()["action"], "signup");
    assert_eq!(requests[1].json()["action"], "login");
    assert!(requests[2].json().get("action").is_none());
}

#[test]
fn siteverify_parses_assurance_access_and_agent() {
    let server = StubServer::start(|_| {
        StubResponse::json(
            200,
            serde_json::json!({
                "success": true,
                "action": "signup",
                "challenge_type": "agent_policy",
                "assurance": 1,
                "access": "limited",
                "agent": {"class": "ai_search", "crawler": "PerplexityBot", "verified": true}
            }),
        )
    });
    let client = Client::new("vsk_secret", &server.url).unwrap();
    let response = client.siteverify("vfy_token", None).unwrap();
    assert_eq!(response.assurance, Some(1));
    assert_eq!(response.access, "limited");
    assert_eq!(
        response.agent,
        Some(AgentInfo {
            class: "ai_search".to_string(),
            crawler: "PerplexityBot".to_string(),
            verified: true,
        })
    );
}

#[test]
fn check_response_enforces_access_and_assurance() {
    let limited = SiteVerifyResponse {
        success: true,
        action: "signup".to_string(),
        assurance: Some(1),
        access: "limited".to_string(),
        ..Default::default()
    };
    let error = check_response_with_options(&limited, Some("signup"), None, None, false)
        .unwrap_err();
    assert_eq!(error.code(), CODE_LIMITED_ACCESS);
    assert_eq!(error.status_code(), 0);
    check_response_with_options(&limited, Some("signup"), None, None, true).unwrap();
    let error = check_response_with_options(&limited, Some("signup"), None, Some(2), true)
        .unwrap_err();
    assert_eq!(error.code(), CODE_INSUFFICIENT_ASSURANCE);
    check_response_with_options(&limited, Some("signup"), None, Some(1), true).unwrap();
    let human = SiteVerifyResponse {
        success: true,
        action: "signup".to_string(),
        assurance: Some(2),
        ..Default::default()
    };
    check_response_with_options(&human, Some("signup"), None, Some(2), false).unwrap();
    let error = check_response_with_options(&human, Some("signup"), None, Some(3), false)
        .unwrap_err();
    assert_eq!(error.code(), CODE_INSUFFICIENT_ASSURANCE);
    let full = SiteVerifyResponse {
        success: true,
        action: "signup".to_string(),
        assurance: Some(2),
        access: "full".to_string(),
        ..Default::default()
    };
    check_response_with_options(&full, Some("signup"), None, None, false).unwrap();
    let unknown = SiteVerifyResponse {
        access: "superadmin".to_string(),
        ..full
    };
    for allow_limited in [false, true] {
        let error =
            check_response_with_options(&unknown, Some("signup"), None, None, allow_limited)
                .unwrap_err();
        assert_eq!(error.code(), CODE_LIMITED_ACCESS);
    }
}
