use std::cell::Cell;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Version, client, server};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const HEAD_LIMIT: usize = 16 * 1024;
const HEADER_COUNT: usize = 64;
const BODY_LIMIT: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const CLIENT_PORT: &str = "x-unifasty-poc-client-port";
const SERVER_PORT: &str = "x-unifasty-poc-server-port";

struct Head {
    host_fields: usize,
    allowed_host: bool,
    length_fields: usize,
    coding_fields: usize,
    policy: Result<(), StatusCode>,
}

impl Head {
    fn values(&self) -> Value {
        json!({
            "host": self.host_fields,
            "content-length": self.length_fields,
            "transfer-encoding": self.coding_fields,
        })
    }
}

fn inspect_head(request: &httparse::Request<'_, '_>) -> Head {
    let mut head = Head {
        host_fields: 0,
        allowed_host: false,
        length_fields: 0,
        coding_fields: 0,
        policy: Ok(()),
    };
    let mut canonical_length = true;
    let mut body_fits = true;
    let mut chunked = true;
    let mut expect = false;
    let mut unsupported = false;
    for field in request.headers.iter() {
        let name = field.name.to_ascii_lowercase();
        match name.as_str() {
            "host" => {
                head.host_fields += 1;
                head.allowed_host = field.value.eq_ignore_ascii_case(b"fixture.test");
            }
            "content-length" => {
                head.length_fields += 1;
                canonical_length =
                    !field.value.is_empty() && field.value.iter().all(u8::is_ascii_digit);
                body_fits = std::str::from_utf8(field.value)
                    .ok()
                    .and_then(|value| value.parse::<usize>().ok())
                    .is_some_and(|length| length <= BODY_LIMIT);
            }
            "transfer-encoding" => {
                head.coding_fields += 1;
                chunked = field.value.eq_ignore_ascii_case(b"chunked");
            }
            "expect" => expect = true,
            "upgrade" | "trailer" => unsupported = true,
            _ => {}
        }
    }
    let origin_form = request.path.is_some_and(|path| path.starts_with('/'));
    head.policy = if request.version != Some(1)
        || !origin_form
        || request.method == Some("CONNECT")
        || head.host_fields != 1
        || !head.allowed_host
        || head.length_fields > 1
        || head.coding_fields > 1
        || (head.length_fields > 0 && head.coding_fields > 0)
        || !canonical_length
        || !chunked
        || unsupported
    {
        Err(StatusCode::BAD_REQUEST)
    } else if expect {
        Err(StatusCode::EXPECTATION_FAILED)
    } else if !body_fits {
        Err(StatusCode::PAYLOAD_TOO_LARGE)
    } else {
        Ok(())
    };
    head
}

async fn peek_head(socket: &TcpStream) -> Result<Head, StatusCode> {
    let mut buffer = [0_u8; HEAD_LIMIT];
    loop {
        let received = socket
            .peek(&mut buffer)
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if received == 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut headers = [httparse::EMPTY_HEADER; HEADER_COUNT];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&buffer[..received]) {
            Ok(httparse::Status::Complete(_)) => return Ok(inspect_head(&request)),
            Err(httparse::Error::TooManyHeaders) => {
                return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            Err(_) => return Err(StatusCode::BAD_REQUEST),
            Ok(httparse::Status::Partial) if received == HEAD_LIMIT => {
                return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            Ok(httparse::Status::Partial) => sleep(Duration::from_millis(1)).await,
        }
    }
}

fn reject(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONNECTION, "close")
        .body(Full::default())
        .unwrap()
}

fn remove_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

async fn forward(
    mut request: Request<Full<Bytes>>,
    upstream: SocketAddr,
    client_port: u16,
    server_port: u16,
) -> Result<Response<Full<Bytes>>, Box<dyn std::error::Error + Send + Sync>> {
    let length = request.body().size_hint().exact().unwrap();
    let had_framing = request.headers().contains_key(header::CONTENT_LENGTH)
        || request.headers().contains_key(header::TRANSFER_ENCODING);
    let headers = request.headers_mut();
    remove_hop_headers(headers);
    headers.remove(header::CONTENT_LENGTH);
    for name in [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
    ] {
        headers.remove(name);
    }
    if had_framing {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    headers.insert(CLIENT_PORT, HeaderValue::from(client_port));
    headers.insert(SERVER_PORT, HeaderValue::from(server_port));
    let stream = TcpStream::connect(upstream).await?;
    let (mut sender, connection) = client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let connection = tokio::spawn(timeout(IO_TIMEOUT, connection));
    let received = async {
        let response = sender.send_request(request).await?;
        let (parts, body) = response.into_parts();
        let data = Limited::new(body, BODY_LIMIT).collect().await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((parts, data.to_bytes()))
    }
    .await;
    connection.abort();
    let (mut parts, data) = received?;
    remove_hop_headers(&mut parts.headers);
    Ok(Response::from_parts(parts, Full::new(data)))
}

async fn handle(
    request: Request<Incoming>,
    head: &Head,
    upstream: Option<SocketAddr>,
    local: SocketAddr,
    peer: SocketAddr,
) -> Response<Full<Bytes>> {
    if upstream.is_some()
        && let Err(status) = head.policy
    {
        return reject(status);
    }
    let (parts, body) = request.into_parts();
    let Ok(body) = Limited::new(body, BODY_LIMIT).collect().await else {
        return reject(StatusCode::BAD_REQUEST);
    };
    if body.trailers().is_some() {
        return reject(StatusCode::BAD_REQUEST);
    }
    let body = body.to_bytes();
    if let Some(upstream) = upstream {
        let request = Request::from_parts(parts, Full::new(body));
        return forward(request, upstream, peer.port(), local.port())
            .await
            .unwrap_or_else(|_| reject(StatusCode::BAD_GATEWAY));
    }
    let values = |name| {
        parts
            .headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().unwrap_or("").to_owned())
            .collect::<Vec<_>>()
    };
    let framing = json!({
        "host": values("host"),
        "content-length": values("content-length"),
        "transfer-encoding": values("transfer-encoding"),
    });
    let expected_body = body.is_empty() || body == "abcde";
    let output = json!({
        "method": parts.method.as_str(),
        "http_version": if parts.version == Version::HTTP_11 { "1.1" } else { "other" },
        "target": parts.uri.path_and_query().map(|target| target.as_str()),
        "received_headers": head.values(),
        "framing": framing,
        "marker": values("x-fixture-marker"),
        "body_length": body.len(),
        "fixture_body_matches": expected_body,
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(output.to_string())))
        .unwrap()
}

async fn serve(
    mut socket: TcpStream,
    peer: SocketAddr,
    upstream: Option<SocketAddr>,
) -> io::Result<()> {
    let head = timeout(IO_TIMEOUT, peek_head(&socket))
        .await
        .unwrap_or(Err(StatusCode::REQUEST_TIMEOUT));
    let head = match head {
        Ok(head) => head,
        Err(status) => {
            let reply =
                format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            socket.write_all(reply.as_bytes()).await?;
            return socket.shutdown().await;
        }
    };
    let local = socket.local_addr()?;
    let initial = Cell::new(true);
    let mut server = server::conn::http1::Builder::new();
    server
        .keep_alive(true)
        .max_headers(HEADER_COUNT)
        .max_buf_size(HEAD_LIMIT)
        .ignore_invalid_headers(false);
    let service = service_fn(|request| async {
        let response = if initial.replace(false) {
            handle(request, &head, upstream, local, peer).await
        } else {
            reject(StatusCode::BAD_REQUEST)
        };
        Ok::<_, std::convert::Infallible>(response)
    });
    let _ = timeout(
        IO_TIMEOUT,
        server.serve_connection(TokioIo::new(socket), service),
    )
    .await;
    Ok(())
}

async fn launch() -> io::Result<()> {
    let upstream: Option<SocketAddr> = std::env::args().nth(1).map(|arg| {
        let port: u16 = arg.parse().expect("expected a loopback upstream port");
        SocketAddr::from(([127, 0, 0, 1], port))
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    println!("{}", listener.local_addr()?.port());
    loop {
        let (socket, peer) = listener.accept().await?;
        serve(socket, peer, upstream).await?;
    }
}

fn main() -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(launch())
}
