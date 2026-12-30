use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{StatusCode, Uri};
use serde_json::Value;

pub const HEAD_LIMIT: usize = 16 * 1024;
pub const HEADER_COUNT: usize = 64;

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const WS_KEY: &str = "sec-websocket-key";
const WS_VERSION: &str = "sec-websocket-version";
const WS_ACCEPT: &str = "sec-websocket-accept";
const WS_EXTENSIONS: &str = "sec-websocket-extensions";

#[derive(Default)]
struct Fields<'a> {
    host: Option<&'a [u8]>,
    length: Option<&'a [u8]>,
    transfer: Option<&'a [u8]>,
    upgrade: Option<&'a [u8]>,
    websocket_key: Option<&'a [u8]>,
    websocket_version: Option<&'a [u8]>,
    websocket_accept: Option<&'a [u8]>,
    websocket_extensions: bool,
    expect: bool,
    connections: Vec<HeaderName>,
}

fn single<'a>(field: &mut Option<&'a [u8]>, bytes: &'a [u8]) -> Result<(), StatusCode> {
    if field.replace(bytes).is_some() {
        return Err(BAD);
    }
    Ok(())
}

fn connection_options(bytes: &[u8]) -> impl Iterator<Item = Result<HeaderName, StatusCode>> + '_ {
    bytes.split(|&byte| byte == b',').map(|part| {
        let value = std::str::from_utf8(part).map_err(|_| BAD)?;
        let value = value.trim_matches([' ', '\t']);
        HeaderName::from_bytes(value.as_bytes()).map_err(|_| BAD)
    })
}

fn inspect<'a>(headers: &[httparse::Header<'a>]) -> Result<Fields<'a>, StatusCode> {
    let mut fields = Fields::default();
    for field in headers {
        let name = HeaderName::from_bytes(field.name.as_bytes()).map_err(|_| BAD)?;
        match name.as_str() {
            "host" => single(&mut fields.host, field.value)?,
            "content-length" => single(&mut fields.length, field.value)?,
            "transfer-encoding" => single(&mut fields.transfer, field.value)?,
            "upgrade" => single(&mut fields.upgrade, field.value)?,
            WS_KEY => single(&mut fields.websocket_key, field.value)?,
            WS_VERSION => single(&mut fields.websocket_version, field.value)?,
            WS_ACCEPT => single(&mut fields.websocket_accept, field.value)?,
            WS_EXTENSIONS => fields.websocket_extensions = true,
            "connection" => {
                for option in connection_options(field.value) {
                    fields.connections.push(option?);
                }
            }
            "expect" => fields.expect = true,
            "trailer" => return Err(BAD),
            _ => {}
        }
    }
    if fields.length.is_some_and(|value| {
        value.is_empty() || !value.iter().all(u8::is_ascii_digit) || fields.transfer.is_some()
    }) || fields
        .transfer
        .is_some_and(|value| !value.eq_ignore_ascii_case(b"chunked"))
        || fields.connections.iter().any(|name| {
            matches!(
                name.as_str(),
                "host" | "content-length" | "transfer-encoding"
            )
        })
    {
        return Err(BAD);
    }
    Ok(fields)
}

fn validate_head_syntax(head: &[u8]) -> Result<(), StatusCode> {
    if head.len() > HEAD_LIMIT {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    if !head.ends_with(b"\r\n\r\n") || head.starts_with(b"\r\n") {
        return Err(BAD);
    }
    for (offset, &byte) in head.iter().enumerate() {
        if (byte == b'\n' && (offset == 0 || head[offset - 1] != b'\r'))
            || (byte == b'\r' && head.get(offset + 1) != Some(&b'\n'))
        {
            return Err(BAD);
        }
    }
    Ok(())
}

fn allowed_host(bytes: &[u8], config: &Value) -> bool {
    let Ok(authority) = std::str::from_utf8(bytes) else {
        return false;
    };
    let host = if let Some((host, port)) = authority.split_once(':') {
        if !port.as_bytes().iter().all(u8::is_ascii_digit)
            || !port.parse::<u16>().is_ok_and(|port| port != 0)
        {
            return false;
        }
        host
    } else {
        authority
    };
    config["hosts"].as_array().is_some_and(|hosts| {
        hosts
            .iter()
            .filter_map(Value::as_str)
            .any(|allowed| host.eq_ignore_ascii_case(allowed))
    })
}

fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

fn validate_target(target: &str) -> Result<&str, StatusCode> {
    let uri = target.parse::<Uri>().map_err(|_| BAD)?;
    if !target.starts_with('/')
        || uri.path_and_query().map(|path| path.as_str()) != Some(target)
        || target.as_bytes().contains(&b'#')
    {
        return Err(BAD);
    }
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    // 経路照合と転送には raw URI を使い、構文と予約領域の検査だけ ASGI の復号後に揃える。
    let mut decoded_path = Vec::with_capacity(path.len());
    let bytes = target.as_bytes();
    let mut offset = 0;
    while offset < bytes.len() {
        let in_path = offset < path.len();
        let byte = bytes[offset];
        if byte == b'%' {
            let high = bytes.get(offset + 1).and_then(|&byte| hex_digit(byte));
            let low = bytes.get(offset + 2).and_then(|&byte| hex_digit(byte));
            let (high, low) = high.zip(low).ok_or(BAD)?;
            let decoded = high * 16 + low;
            if in_path {
                if matches!(decoded, b'/' | b'\\' | 0..=31 | 127) {
                    return Err(BAD);
                }
                decoded_path.push(decoded);
            }
            offset += 3;
        } else {
            if in_path {
                if byte == b'\\' {
                    return Err(BAD);
                }
                decoded_path.push(byte);
            }
            offset += 1;
        }
    }
    let decoded_path = std::str::from_utf8(&decoded_path).map_err(|_| BAD)?;
    if decoded_path
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(BAD);
    }
    if matches_prefix(decoded_path, "/__unifasty") {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(path)
}

fn matches_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|suffix| suffix.is_empty() || prefix.ends_with('/') || suffix.starts_with('/'))
}

pub fn route<'a>(path: &str, config: &'a Value) -> Option<&'a Value> {
    config["routes"]
        .as_array()?
        .iter()
        .filter_map(|route| Some((route["prefix"].as_str()?, route)))
        .filter(|(prefix, _)| matches_prefix(path, prefix))
        .max_by_key(|(prefix, _)| prefix.len())
        .map(|(_, route)| route)
}

fn base64_size(value: &[u8], len: usize) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let significant = (len * 8).div_ceil(6);
    let total = len.div_ceil(3) * 4;
    if value.len() != total {
        return false;
    }
    let (data, padding) = value.split_at(significant);
    let unused = significant * 6 - len * 8;
    data.iter().all(|byte| ALPHABET.contains(byte))
        && padding.iter().all(|&byte| byte == b'=')
        && data.last().is_some_and(|last| {
            ALPHABET
                .iter()
                .position(|byte| byte == last)
                .is_some_and(|index| index % (1 << unused) == 0)
        })
}

fn websocket_upgrade(connections: &[HeaderName], upgrade: Option<&[u8]>) -> bool {
    upgrade.is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
        && connections.contains(&header::UPGRADE)
        && !connections
            .iter()
            .any(|name| matches!(name.as_str(), "close" | WS_KEY | WS_VERSION | WS_ACCEPT))
}

pub fn validate(head: &[u8], config: &Value) -> Result<bool, StatusCode> {
    validate_head_syntax(head)?;
    let mut headers = [httparse::EMPTY_HEADER; HEADER_COUNT];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(head) {
        Ok(httparse::Status::Complete(end)) if end == head.len() => {}
        Err(httparse::Error::TooManyHeaders) => {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        _ => return Err(BAD),
    }
    let method = request.method.ok_or(BAD)?;
    let target = request.path.ok_or(BAD)?;
    let first_line = head.split(|&byte| byte == b'\n').next().ok_or(BAD)?;
    let mut parts = first_line.split(|&byte| byte == b' ');
    if request.version != Some(1)
        || method == "CONNECT"
        || parts.next() != Some(method.as_bytes())
        || parts.next() != Some(target.as_bytes())
        || parts.next() != Some(b"HTTP/1.1\r")
        || parts.next().is_some()
    {
        return Err(BAD);
    }
    let path = validate_target(target)?;
    let fields = inspect(request.headers)?;
    if !fields.host.is_some_and(|host| allowed_host(host, config))
        || fields.websocket_accept.is_some()
    {
        return Err(BAD);
    }
    if fields.expect {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    let length = fields.length.map_or(Ok(0), |bytes| {
        std::str::from_utf8(bytes)
            .map_err(|_| BAD)?
            .parse::<u64>()
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)
    })?;
    let limit = config["limits"]["body_bytes"].as_u64().ok_or(BAD)?;
    if length > limit {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if fields.upgrade.is_none() && !fields.connections.contains(&header::UPGRADE) {
        return Ok(false);
    }
    if method != "GET"
        || route(path, config).and_then(|route| route["mode"].as_str()) != Some("websocket")
        || !websocket_upgrade(&fields.connections, fields.upgrade)
        || !fields
            .websocket_key
            .is_some_and(|value| base64_size(value, 16))
        || fields.websocket_version != Some(b"13")
        || fields.transfer.is_some()
        || length != 0
    {
        return Err(BAD);
    }
    Ok(true)
}

pub fn validate_response(head: &[u8]) -> Result<(), StatusCode> {
    validate_response_head(head).map_err(|_| StatusCode::BAD_GATEWAY)
}

fn validate_response_head(head: &[u8]) -> Result<(), StatusCode> {
    validate_head_syntax(head)?;
    let start = head.strip_prefix(b"HTTP/1.1 ").ok_or(BAD)?;
    if start.get(3) != Some(&b' ') || !start[..3].iter().all(u8::is_ascii_digit) {
        return Err(BAD);
    }
    let mut headers = [httparse::EMPTY_HEADER; HEADER_COUNT];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(head) != Ok(httparse::Status::Complete(head.len()))
        || response.version != Some(1)
    {
        return Err(BAD);
    }
    let fields = inspect(response.headers)?;
    match response.code {
        Some(101)
            if websocket_upgrade(&fields.connections, fields.upgrade)
                && fields
                    .websocket_accept
                    .is_some_and(|value| base64_size(value, 20))
                && !fields.websocket_extensions
                && fields.length.is_none()
                && fields.transfer.is_none() =>
        {
            Ok(())
        }
        Some(204) if fields.length.is_some() || fields.transfer.is_some() => Err(BAD),
        Some(200..=599) => Ok(()),
        _ => Err(BAD),
    }
}

pub fn sanitize(headers: &mut HeaderMap, websocket: bool) -> Result<(), StatusCode> {
    let mut nominated = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        for option in connection_options(value.as_bytes()) {
            nominated.push(option?);
        }
    }
    if websocket {
        let mut upgrades = headers.get_all(header::UPGRADE).iter();
        let upgrade = upgrades.next().map(HeaderValue::as_bytes);
        if upgrades.next().is_some() || !websocket_upgrade(&nominated, upgrade) {
            return Err(BAD);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    let remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str();
            name.starts_with("x-forwarded-")
                || name.starts_with("x-unifasty-")
                || matches!(
                    name,
                    "connection"
                        | "proxy-connection"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                        | "keep-alive"
                        | "te"
                        | "trailer"
                        | "transfer-encoding"
                        | "content-length"
                        | "upgrade"
                        | "http2-settings"
                        | "forwarded"
                        | "x-real-ip"
                        | WS_EXTENSIONS
                )
        })
        .cloned()
        .collect();
    for name in remove {
        headers.remove(name);
    }
    if websocket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn config() -> Value {
        json!({
            "hosts": ["fixture.test"],
            "limits": {"body_bytes": 64},
            "routes": [
                {"id": "all", "prefix": "/", "mode": "http"},
                {"id": "chat", "prefix": "/chat", "mode": "websocket"},
                {"id": "stream", "prefix": "/chat/events/", "mode": "sse"}
            ]
        })
    }

    #[test]
    fn valid_origin_form_retains_route_and_query_bytes() {
        let config = config();
        let target = "/chat/messages/%E3%81%82?tag=y%20z&tag=a%2Fb";
        assert_eq!(validate_target(target), Ok("/chat/messages/%E3%81%82"));
        let head = format!("GET {target} HTTP/1.1\r\nHost: FIXTURE.TEST:8080\r\n\r\n");
        assert_eq!(validate(head.as_bytes(), &config), Ok(false));
        assert_eq!(route("/chat/messages", &config).unwrap()["id"], "chat");
        assert_eq!(route("/chatter", &config).unwrap()["id"], "all");
        assert_eq!(route("/chat/events/2026", &config).unwrap()["id"], "stream");
    }

    #[test]
    fn websocket_handshake_allows_browser_extension_offer() {
        let head = b"GET /chat HTTP/1.1\r\nHost: fixture.test\r\nConnection: Upgrade\r\n\
            Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
            Sec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
        assert_eq!(validate(head, &config()), Ok(true));
        let response = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
            Upgrade: WebSocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        assert_eq!(validate_response(response), Ok(()));
    }

    #[test]
    fn strips_hop_and_forwarding_fields_but_preserves_repeat_values() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("X-Local, Upgrade"),
        );
        headers.insert(header::UPGRADE, HeaderValue::from_static("WebSocket"));
        headers.insert("x-local", HeaderValue::from_static("fixture"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("fixture"));
        headers.insert("x-unifasty-client", HeaderValue::from_static("fixture"));
        headers.append(header::SET_COOKIE, HeaderValue::from_static("a=one"));
        headers.append(header::SET_COOKIE, HeaderValue::from_static("b=two"));
        assert_eq!(sanitize(&mut headers, true), Ok(()));
        assert_eq!(headers[header::UPGRADE], "websocket");
        assert_eq!(headers[header::CONNECTION], "upgrade");
        assert_eq!(headers.len(), 4);
        assert_eq!(
            headers
                .get_all(header::SET_COOKIE)
                .iter()
                .collect::<Vec<_>>(),
            &["a=one", "b=two"],
        );
    }

    #[test]
    fn declared_body_above_budget_is_rejected_at_head() {
        let head = b"POST /upload HTTP/1.1\r\nHost: fixture.test\r\nContent-Length: 65\r\n\r\n";
        assert_eq!(
            validate(head, &config()),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
    }
}
