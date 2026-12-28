#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("request body is JSON")
    }
}

#[derive(Clone)]
pub struct StubResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl StubResponse {
    pub fn json(status: u16, value: serde_json::Value) -> Self {
        StubResponse {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(&value).unwrap(),
        }
    }

    pub fn raw(status: u16, body: impl Into<Vec<u8>>) -> Self {
        StubResponse {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }
}

type Responder = Box<dyn Fn(&RecordedRequest) -> StubResponse + Send + Sync>;

struct StubState {
    requests: Vec<RecordedRequest>,
    responder: Responder,
    delay: Duration,
}

pub struct StubServer {
    pub url: String,
    state: Arc<Mutex<StubState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl StubServer {
    pub fn start(
        responder: impl Fn(&RecordedRequest) -> StubResponse + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(StubState {
            requests: Vec::new(),
            responder: Box::new(responder),
            delay: Duration::ZERO,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let conn_state = Arc::clone(&thread_state);
                        thread::spawn(move || handle_connection(stream, conn_state));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        StubServer {
            url: format!("http://{}", addr),
            state,
            stop,
            handle: Some(handle),
        }
    }

    pub fn set_responder(
        &self,
        responder: impl Fn(&RecordedRequest) -> StubResponse + Send + Sync + 'static,
    ) {
        self.state.lock().unwrap().responder = Box::new(responder);
    }

    pub fn set_delay(&self, delay: Duration) {
        self.state.lock().unwrap().delay = delay;
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().unwrap().requests.clone()
    }
}

impl Drop for StubServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<StubState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                if let Some(index) = find_bytes(&buffer, b"\r\n\r\n") {
                    header_end = index + 4;
                    break;
                }
                if buffer.len() > 1 << 20 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let header_text = String::from_utf8_lossy(&buffer[..header_end - 4]);
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => body.extend_from_slice(&chunk[..read]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let request = RecordedRequest {
        method,
        path,
        headers,
        body,
    };
    let (response, delay) = {
        let mut guard = state.lock().unwrap();
        guard.requests.push(request.clone());
        let response = (guard.responder)(&request);
        (response, guard.delay)
    };
    if !delay.is_zero() {
        thread::sleep(delay);
    }
    let reason = match response.status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, reason);
    for (name, value) in &response.headers {
        head.push_str(&format!("{}: {}\r\n", name, value));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.body.len()
    ));
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&response.body);
    let _ = stream.flush();
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Standard mock of the siteverify endpoint with token fixtures token_good,
/// token_used, token_bad, token_wrong_action, token_wrong_host.
pub fn standard_mock_verity(
    stub: &StubServer,
    action: &'static str,
    want_secret: &'static str,
    want_remote_ip: Option<&'static str>,
) {
    stub.set_responder(move |request| {
        if request.path != "/api/v1/siteverify" || request.method != "POST" {
            return StubResponse::raw(404, b"bad path".to_vec());
        }
        let data = request.json();
        if data.get("secret").and_then(|value| value.as_str()) != Some(want_secret) {
            return StubResponse::json(
                200,
                serde_json::json!({"success": false, "error-codes": ["invalid-input-secret"]}),
            );
        }
        let token = data
            .get("response")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        if let Some(expected_ip) = want_remote_ip {
            if data.get("remoteip").and_then(|value| value.as_str()) != Some(expected_ip) {
                return StubResponse::raw(500, b"wrong remote ip".to_vec());
            }
        }
        if token == "vfy_good" {
            return StubResponse::json(
                200,
                serde_json::json!({
                    "success": true,
                    "sitekey": "pub_test",
                    "action": action,
                    "hostname": "app.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "image",
                    "error-codes": [],
                    "assurance": 2
                }),
            );
        }
        if token == "vfy_limited" {
            return StubResponse::json(
                200,
                serde_json::json!({
                    "success": true,
                    "sitekey": "pub_test",
                    "action": action,
                    "hostname": "app.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "agent_policy",
                    "error-codes": [],
                    "assurance": 1,
                    "access": "limited",
                    "agent": {
                        "class": "ai_search",
                        "crawler": "PerplexityBot",
                        "verified": true
                    }
                }),
            );
        }
        if token == "vfy_superadmin" {
            return StubResponse::json(
                200,
                serde_json::json!({
                    "success": true,
                    "sitekey": "pub_test",
                    "action": action,
                    "hostname": "app.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "agent_policy",
                    "error-codes": [],
                    "assurance": 2,
                    "access": "superadmin"
                }),
            );
        }
        if token == "vfy_used" {
            return StubResponse::json(
                200,
                serde_json::json!({"success": false, "error-codes": ["timeout-or-duplicate"]}),
            );
        }
        if token == "vfy_bad" {
            return StubResponse::json(
                200,
                serde_json::json!({"success": false, "error-codes": ["invalid-input-response"]}),
            );
        }
        if token == "vfy_wrong_action" {
            return StubResponse::json(
                200,
                serde_json::json!({
                    "success": true,
                    "sitekey": "pub_test",
                    "action": "login",
                    "hostname": "app.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "image",
                    "error-codes": []
                }),
            );
        }
        if token == "vfy_wrong_host" {
            return StubResponse::json(
                200,
                serde_json::json!({
                    "success": true,
                    "sitekey": "pub_test",
                    "action": action,
                    "hostname": "other.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "image",
                    "error-codes": []
                }),
            );
        }
        StubResponse::json(
            200,
            serde_json::json!({"success": false, "error-codes": ["invalid-input-response"]}),
        )
    });
}
