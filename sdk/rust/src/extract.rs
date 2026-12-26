//! Framework-neutral token extraction mirroring the Go SDK rules.
//!
//! Order: `X-Verity-Token` -> `Authorization: Bearer` -> non-JSON form body
//! field -> query field (default `verity_token`). JSON bodies are never parsed.
//! Form bodies are capped at 1 MiB and unknown-length bodies must be read
//! through [`read_bounded_body`], which fails closed when the cap is exceeded.

use std::io::{self, Read};

pub const MAX_FORM_BODY_BYTES: usize = 1 << 20;
pub const DEFAULT_TOKEN_FIELD: &str = "verity_token";

fn trim(value: &str) -> &str {
    value.trim()
}

pub fn media_type(content_type: &str) -> &str {
    content_type
        .split_once(';')
        .map(|(media, _)| media)
        .unwrap_or(content_type)
        .trim()
}

pub fn is_json_content_type(content_type: &str) -> bool {
    let media = media_type(content_type).to_ascii_lowercase();
    media == "application/json" || media.ends_with("+json")
}

pub fn is_form_content_type(content_type: &str) -> bool {
    matches!(
        media_type(content_type).to_ascii_lowercase().as_str(),
        "application/x-www-form-urlencoded" | "multipart/form-data"
    )
}

/// Extract `X-Verity-Token` or `Authorization: Bearer <token>` from headers.
/// Header names are matched case-insensitively.
pub fn token_from_headers(headers: &[(&str, &str)]) -> Option<String> {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-verity-token") {
            let token = trim(value);
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("authorization") {
            let auth = trim(value);
            if let Some((scheme, rest)) = auth.split_once(' ') {
                if scheme.eq_ignore_ascii_case("bearer") {
                    let token = trim(rest);
                    if !token.is_empty() {
                        return Some(token.to_string());
                    }
                }
            }
        }
    }
    None
}

fn content_type_param(content_type: &str, key: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=') {
            if name.trim().eq_ignore_ascii_case(key) {
                let mut value = value.trim();
                if value.len() >= 2
                    && ((value.starts_with('"') && value.ends_with('"'))
                        || (value.starts_with('\'') && value.ends_with('\'')))
                {
                    value = &value[1..value.len() - 1];
                }
                return Some(value.to_string());
            }
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn multipart_field(body: &[u8], content_type: &str, field: &str) -> Option<String> {
    let boundary = content_type_param(content_type, "boundary")?;
    let delimiter = format!("--{boundary}");
    let delimiter_bytes = delimiter.as_bytes();
    let mut positions = Vec::new();
    let mut cursor = 0usize;
    while cursor <= body.len() {
        match find_bytes(&body[cursor..], delimiter_bytes) {
            Some(offset) => {
                let position = cursor + offset;
                positions.push(position);
                cursor = position + delimiter_bytes.len();
            }
            None => break,
        }
    }
    if positions.len() < 2 {
        return None;
    }
    for pair in positions.windows(2) {
        let mut segment = &body[pair[0] + delimiter_bytes.len()..pair[1]];
        if segment.starts_with(b"--") {
            continue;
        }
        if segment.starts_with(b"\r\n") {
            segment = &segment[2..];
        } else if segment.starts_with(b"\n") {
            segment = &segment[1..];
        }
        if segment.ends_with(b"\r\n") {
            segment = &segment[..segment.len() - 2];
        } else if segment.ends_with(b"\n") {
            segment = &segment[..segment.len() - 1];
        }
        let (headers, content) = if let Some(index) = find_bytes(segment, b"\r\n\r\n") {
            (&segment[..index], &segment[index + 4..])
        } else if let Some(index) = find_bytes(segment, b"\n\n") {
            (&segment[..index], &segment[index + 2..])
        } else {
            continue;
        };
        let headers = String::from_utf8_lossy(headers);
        let mut matches_field = false;
        for line in headers.lines() {
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("content-disposition") {
                    if let Some((_, name_value)) = value
                        .split(';')
                        .filter_map(|part| part.trim().split_once('='))
                        .find(|(key, _)| key.trim().eq_ignore_ascii_case("name"))
                    {
                        let mut name_value = name_value.trim();
                        if name_value.len() >= 2
                            && ((name_value.starts_with('"') && name_value.ends_with('"'))
                                || (name_value.starts_with('\'') && name_value.ends_with('\'')))
                        {
                            name_value = &name_value[1..name_value.len() - 1];
                        }
                        if name_value == field {
                            matches_field = true;
                        }
                    }
                }
            }
        }
        if matches_field {
            return Some(String::from_utf8_lossy(content).into_owned());
        }
    }
    None
}

/// Return the trimmed form field value, or `None` when the field is absent.
/// An empty field value returns `Some("")` so it shadows a query value.
pub fn token_from_form_body(
    body: &[u8],
    content_type: &str,
    field: Option<&str>,
) -> Option<String> {
    let field = field.unwrap_or(DEFAULT_TOKEN_FIELD);
    match media_type(content_type).to_ascii_lowercase().as_str() {
        "application/x-www-form-urlencoded" => {
            form_urlencoded::parse(body)
                .find(|(key, _)| key == field)
                .map(|(_, value)| trim(&value).to_string())
        }
        "multipart/form-data" => {
            multipart_field(body, content_type, field).map(|value| trim(&value).to_string())
        }
        _ => None,
    }
}

/// Return the trimmed query field value, or `None` when absent.
pub fn token_from_query(query: &str, field: Option<&str>) -> Option<String> {
    let field = field.unwrap_or(DEFAULT_TOKEN_FIELD);
    let query = query.strip_prefix('?').unwrap_or(query);
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == field)
        .map(|(_, value)| trim(&value).to_string())
}

/// Extract a token from already-buffered request parts (Go order).
pub fn extract_token(
    headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: &[u8],
    query: Option<&str>,
    token_field: Option<&str>,
) -> Option<String> {
    let field = token_field.unwrap_or(DEFAULT_TOKEN_FIELD);
    if let Some(token) = token_from_headers(headers) {
        return Some(token);
    }
    if is_json_content_type(content_type.unwrap_or("")) {
        return None;
    }
    if body.len() > MAX_FORM_BODY_BYTES {
        return None;
    }
    if let Some(form_token) = token_from_form_body(body, content_type.unwrap_or(""), Some(field)) {
        return if form_token.is_empty() {
            None
        } else {
            Some(form_token)
        };
    }
    if let Some(query_token) = token_from_query(query.unwrap_or(""), Some(field)) {
        return if query_token.is_empty() {
            None
        } else {
            Some(query_token)
        };
    }
    None
}

/// Read a body stream through a hard cap.
///
/// Returns `Ok(None)` when the declared length or actual bytes exceed
/// `max_bytes`; callers must fail closed in that case.
pub fn read_bounded_body<R: Read>(
    reader: &mut R,
    content_length: Option<u64>,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    if let Some(length) = content_length {
        if length > max_bytes as u64 {
            return Ok(None);
        }
    }
    let mut data = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let remaining = max_bytes + 1 - data.len();
        if remaining == 0 {
            return Ok(None);
        }
        let to_read = remaining.min(buffer.len());
        let read = reader.read(&mut buffer[..to_read])?;
        if read == 0 {
            break;
        }
        data.extend_from_slice(&buffer[..read]);
        if data.len() > max_bytes {
            return Ok(None);
        }
    }
    Ok(Some(data))
}

/// Strip a port and IPv6 brackets from a remote address string.
pub fn normalize_remote_ip(value: Option<&str>) -> String {
    let addr = value.unwrap_or("").trim();
    if addr.is_empty() {
        return String::new();
    }
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
        return addr.trim_matches(|c| c == '[' || c == ']').to_string();
    }
    if addr.matches(':').count() == 1 {
        if let Some((host, port)) = addr.rsplit_once(':') {
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                return host.to_string();
            }
        }
    }
    addr.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_order_and_bearer() {
        let headers = [
            ("X-Verity-Token", "  header-token  "),
            ("Authorization", "Bearer bearer-token"),
        ];
        assert_eq!(token_from_headers(&headers).as_deref(), Some("header-token"));
        assert_eq!(
            token_from_headers(&[("authorization", "bEaReR   bearer-token  ")]).as_deref(),
            Some("bearer-token")
        );
        assert_eq!(
            token_from_headers(&[("Authorization", "Basic dXNlcjpwYXNz")]),
            None
        );
        assert_eq!(token_from_headers(&[("X-Verity-Token", "   ")]), None);
    }

    #[test]
    fn extraction_order_and_shadowing() {
        let form = b"verity_token=form-token";
        let headers = [
            ("Authorization", "Bearer bearer-token"),
            ("X-Verity-Token", "header-token"),
        ];
        assert_eq!(
            extract_token(
                &headers,
                Some("application/x-www-form-urlencoded"),
                form,
                Some("verity_token=query-token"),
                None
            )
            .as_deref(),
            Some("header-token")
        );
        assert_eq!(
            extract_token(
                &[("Authorization", "Bearer b")],
                Some("application/x-www-form-urlencoded"),
                form,
                Some("verity_token=query-token"),
                None
            )
            .as_deref(),
            Some("b")
        );
        assert_eq!(
            extract_token(
                &[],
                Some("application/x-www-form-urlencoded"),
                form,
                Some("verity_token=query-token"),
                None
            )
            .as_deref(),
            Some("form-token")
        );
        assert_eq!(
            extract_token(&[], None, b"", Some("verity_token=query-token"), None).as_deref(),
            Some("query-token")
        );
        assert_eq!(
            extract_token(
                &[],
                Some("application/x-www-form-urlencoded"),
                b"verity_token=",
                Some("verity_token=query-token"),
                None
            ),
            None
        );
    }

    #[test]
    fn json_body_and_query_ignored() {
        assert!(is_json_content_type("application/json; charset=utf-8"));
        assert!(is_json_content_type("application/merge-patch+json"));
        assert!(!is_json_content_type("text/plain"));
        assert_eq!(
            extract_token(
                &[],
                Some("application/json"),
                br#"{"verity_token":"in-json"}"#,
                Some("verity_token=query-ignored"),
                None
            ),
            None
        );
        assert_eq!(
            extract_token(
                &[("X-Verity-Token", "hdr")],
                Some("application/json"),
                b"{}",
                None,
                None
            )
            .as_deref(),
            Some("hdr")
        );
    }

    #[test]
    fn multipart_token() {
        let body = b"--verityboundary\r\nContent-Disposition: form-data; name=\"verity_token\"\r\n\r\nmulti-token\r\n--verityboundary\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\na@b.c\r\n--verityboundary--\r\n";
        let ct = "multipart/form-data; boundary=verityboundary";
        assert_eq!(
            token_from_form_body(body, ct, None).as_deref(),
            Some("multi-token")
        );
        assert_eq!(
            extract_token(&[], Some(ct), body, None, None).as_deref(),
            Some("multi-token")
        );
        let quoted = "multipart/form-data; boundary=\"verityboundary\"";
        assert_eq!(
            extract_token(&[], Some(quoted), body, None, None).as_deref(),
            Some("multi-token")
        );
    }

    #[test]
    fn oversized_body_fails_closed() {
        let mut big = b"verity_token=token&pad=".to_vec();
        big.extend(std::iter::repeat(b'a').take(MAX_FORM_BODY_BYTES + 10));
        assert_eq!(
            extract_token(
                &[],
                Some("application/x-www-form-urlencoded"),
                &big,
                Some("verity_token=query"),
                None
            ),
            None
        );
        let declared = read_bounded_body(
            &mut &big[..],
            Some(big.len() as u64),
            MAX_FORM_BODY_BYTES,
        )
        .unwrap();
        assert!(declared.is_none());
        let chunked = read_bounded_body(&mut &big[..], None, MAX_FORM_BODY_BYTES).unwrap();
        assert!(chunked.is_none());
        let small_body = b"verity_token=chunked-ok";
        let small = read_bounded_body(
            &mut &small_body[..],
            None,
            MAX_FORM_BODY_BYTES,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            token_from_form_body(&small, "application/x-www-form-urlencoded", None).as_deref(),
            Some("chunked-ok")
        );
    }

    #[test]
    fn custom_field_and_remote_ip() {
        assert_eq!(
            extract_token(&[], None, b"", Some("captcha=field-token"), Some("captcha")).as_deref(),
            Some("field-token")
        );
        assert_eq!(normalize_remote_ip(Some("203.0.113.5:43210")), "203.0.113.5");
        assert_eq!(normalize_remote_ip(Some("[2001:db8::1]:443")), "2001:db8::1");
        assert_eq!(normalize_remote_ip(Some("203.0.113.9")), "203.0.113.9");
        assert_eq!(normalize_remote_ip(Some("2001:db8::1")), "2001:db8::1");
        assert_eq!(normalize_remote_ip(None), "");
    }
}
