//! Verity v3.1 admin device passport client.
//!
//! Calls `/api/v1/admin/devices` with a full-scope admin API key (`vak_...`)
//! via `Authorization: Bearer`. Device credentials are capabilities: never log
//! them.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{read_body_limited, validate_server_url, DEFAULT_TIMEOUT};
use crate::error::Error;

pub const ADMIN_DEVICES_PATH: &str = "/api/v1/admin/devices";

/// Body of `POST /api/v1/admin/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateDeviceRequest {
    pub label: String,
    pub host: String,
    pub mode: String,
    pub expires_days: u32,
}

impl CreateDeviceRequest {
    pub fn new(
        label: impl Into<String>,
        host: impl Into<String>,
        mode: impl Into<String>,
        expires_days: u32,
    ) -> Self {
        Self {
            label: label.into(),
            host: host.into(),
            mode: mode.into(),
            expires_days,
        }
    }
}

/// Enrolled Verity-gate device passport (Verity v3.1).
///
/// `credential` is the exact server value: `https://<host>/d/<vd_...>/` in
/// `url` mode or the raw `vd_...` token in `header` mode. It is blank for
/// revoked or expired devices. `url` and `token` are derived from
/// `credential` for convenience.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub label: String,
    pub host: String,
    pub mode: String,
    pub credential: String,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub last_seen_at: Option<String>,
    pub url: String,
    pub token: String,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn shown(value: &str) -> &str {
            if value.is_empty() {
                ""
            } else {
                "<redacted>"
            }
        }
        f.debug_struct("Device")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("host", &self.host)
            .field("mode", &self.mode)
            .field("credential", &shown(&self.credential))
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("last_seen_at", &self.last_seen_at)
            .field("url", &shown(&self.url))
            .field("token", &shown(&self.token))
            .finish()
    }
}

#[derive(Deserialize)]
struct DeviceWire {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    credential: String,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    revoked_at: Option<String>,
    #[serde(default)]
    last_seen_at: Option<String>,
}

impl DeviceWire {
    fn into_device(self) -> Device {
        let mut device = Device {
            id: self.id,
            label: self.label,
            host: self.host,
            mode: self.mode,
            credential: self.credential,
            created_at: self.created_at,
            expires_at: self.expires_at,
            revoked_at: self.revoked_at,
            last_seen_at: self.last_seen_at,
            url: String::new(),
            token: String::new(),
        };
        device.derive_credential_fields();
        device
    }
}

impl Device {
    fn derive_credential_fields(&mut self) {
        self.url.clear();
        self.token.clear();
        if self.credential.is_empty() {
            return;
        }
        match self.mode.as_str() {
            "url" => {
                if self.credential.starts_with("https://") {
                    self.url = self.credential.clone();
                }
                if let Some(index) = self.credential.find("/d/") {
                    let rest = &self.credential[index + 3..];
                    let rest = rest.strip_suffix('/').unwrap_or(rest);
                    if !rest.is_empty() && !rest.contains('/') {
                        self.token = rest.to_string();
                    }
                }
            }
            "header" => self.token = self.credential.clone(),
            _ => {}
        }
    }
}

/// Builder for [`AdminClient`].
#[derive(Clone, Default)]
pub struct AdminClientBuilder {
    api_key: Option<String>,
    server_url: Option<String>,
    timeout: Option<Duration>,
}

impl std::fmt::Debug for AdminClientBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminClientBuilder")
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("server_url", &self.server_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl AdminClientBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    pub fn server_url(mut self, server_url: impl Into<String>) -> Self {
        self.server_url = Some(server_url.into());
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn build(self) -> Result<AdminClient, Error> {
        let api_key = self.api_key.unwrap_or_default();
        if api_key.trim().is_empty() {
            return Err(Error::invalid_config("admin API key is required"));
        }
        let server_url = validate_server_url(&self.server_url.unwrap_or_default())?;
        let timeout = match self.timeout {
            Some(timeout) if !timeout.is_zero() => timeout,
            _ => DEFAULT_TIMEOUT,
        };
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(timeout)
            .timeout(timeout)
            .build();
        Ok(AdminClient {
            api_key,
            server_url,
            timeout,
            agent,
        })
    }
}

/// Blocking Verity admin device client using a full-scope `vak_` API key.
#[derive(Clone)]
pub struct AdminClient {
    api_key: String,
    server_url: String,
    timeout: Duration,
    agent: ureq::Agent,
}

impl std::fmt::Debug for AdminClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminClient")
            .field("server_url", &self.server_url)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl AdminClient {
    /// Create a client with the default 5s timeout.
    pub fn new(api_key: impl Into<String>, server_url: impl Into<String>) -> Result<Self, Error> {
        AdminClientBuilder::new()
            .api_key(api_key)
            .server_url(server_url)
            .build()
    }

    pub fn builder() -> AdminClientBuilder {
        AdminClientBuilder::new()
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn authorization(&self) -> String {
        format!("Bearer {}", self.api_key)
    }

    /// List enrolled devices (`GET /api/v1/admin/devices`).
    pub fn list_devices(&self) -> Result<Vec<Device>, Error> {
        let url = format!("{}{}", self.server_url, ADMIN_DEVICES_PATH);
        let result = self
            .agent
            .get(&url)
            .set("Accept", "application/json")
            .set("Authorization", &self.authorization())
            .call();
        let (status, body) = finish(result)?;
        parse_devices(status, &body)
    }

    /// Enroll a device passport (`POST /api/v1/admin/devices`). The returned
    /// device carries the newly signed credential.
    pub fn create_device(&self, request: &CreateDeviceRequest) -> Result<Device, Error> {
        let url = format!("{}{}", self.server_url, ADMIN_DEVICES_PATH);
        let result = self
            .agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("Accept", "application/json")
            .set("Authorization", &self.authorization())
            .send_json(request);
        let (status, body) = finish(result)?;
        parse_device(status, &body)
    }

    /// Revoke a device immediately (`DELETE /api/v1/admin/devices/{id}`).
    /// The returned device has a blank credential.
    pub fn revoke_device(&self, id: &str) -> Result<Device, Error> {
        let encoded: String = form_urlencoded::byte_serialize(id.as_bytes()).collect();
        let url = format!("{}{}/{}", self.server_url, ADMIN_DEVICES_PATH, encoded);
        let result = self
            .agent
            .delete(&url)
            .set("Accept", "application/json")
            .set("Authorization", &self.authorization())
            .call();
        let (status, body) = finish(result)?;
        parse_device(status, &body)
    }
}

fn finish(result: Result<ureq::Response, ureq::Error>) -> Result<(u16, Vec<u8>), Error> {
    match result {
        Ok(response) => {
            let status = response.status();
            if !(200..=299).contains(&status) {
                let body = read_body_limited(response).unwrap_or_default();
                return Err(Error::from_http(status as u16, &body));
            }
            let body = read_body_limited(response)?;
            Ok((status as u16, body))
        }
        Err(ureq::Error::Status(status, response)) => {
            let body = read_body_limited(response).unwrap_or_default();
            Err(Error::from_http(status as u16, &body))
        }
        Err(ureq::Error::Transport(transport)) => {
            Err(Error::server_unreachable(transport.to_string()))
        }
    }
}

fn parse_envelope(status: u16, body: &[u8]) -> Result<serde_json::Map<String, Value>, Error> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| Error::invalid_server_response("malformed device response", status))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| Error::invalid_server_response("malformed device response", status))
}

fn parse_device(status: u16, body: &[u8]) -> Result<Device, Error> {
    let object = parse_envelope(status, body)?;
    let raw = object
        .get("device")
        .ok_or_else(|| Error::invalid_server_response("malformed device response", status))?;
    if !raw.is_object() {
        return Err(Error::invalid_server_response(
            "malformed device response",
            status,
        ));
    }
    let wire: DeviceWire = serde_json::from_value(raw.clone())
        .map_err(|_| Error::invalid_server_response("malformed device response", status))?;
    Ok(wire.into_device())
}

fn parse_devices(status: u16, body: &[u8]) -> Result<Vec<Device>, Error> {
    let object = parse_envelope(status, body)?;
    let items = object
        .get("devices")
        .and_then(|value| value.as_array())
        .ok_or_else(|| Error::invalid_server_response("malformed device response", status))?;
    let mut devices = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(Error::invalid_server_response(
                "malformed device response",
                status,
            ));
        }
        let wire: DeviceWire = serde_json::from_value(item.clone())
            .map_err(|_| Error::invalid_server_response("malformed device response", status))?;
        devices.push(wire.into_device());
    }
    Ok(devices)
}
