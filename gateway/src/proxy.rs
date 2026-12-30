use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, client, upgrade};
use hyper_util::rt::TokioIo;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use tokio::io::copy_bidirectional_with_sizes;
use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use crate::body::StreamBody;
use crate::config::Config;
use crate::observe::Observe;
use crate::policy::{self, HEAD_LIMIT, HEADER_COUNT};
use crate::pool::{AcquireError, Lease, Pool};
use crate::rollout::{GenerationLease, Rollout};
use crate::rules::Rules;
use crate::transport::{Progress, Transport, idle_tunnel};

pub const DEFAULT_IDLE: Duration = Duration::from_secs(60);
const UPSTREAM_CONNECT: Duration = Duration::from_secs(2);
const RESPONSE_START: Duration = Duration::from_secs(30);
const UPGRADE_START: Duration = Duration::from_secs(5);

pub type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;

#[derive(Clone)]
pub struct Client {
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub https: bool,
    pub server_name: Option<String>,
    pub socket_slot: Arc<OwnedSemaphorePermit>,
}

pub struct Proxy {
    pub config: Config,
    pub observe: Observe,
    pub rules: Rules,
    pool: Option<Arc<Pool>>,
    rollout: Option<Arc<Rollout>>,
    normal: Arc<Semaphore>,
    long_lived: Arc<Semaphore>,
    queue: Arc<Semaphore>,
}

enum Reservation {
    Fixed {
        _permit: OwnedSemaphorePermit,
    },
    Pooled {
        lease: Lease,
        _generation: Option<GenerationLease>,
    },
}

impl Proxy {
    pub fn new(
        config: Config,
        observe: Observe,
        rules: Rules,
        rollout: Option<Arc<Rollout>>,
    ) -> Self {
        let pool = if rollout.is_some() {
            None
        } else {
            config
                .pool_root
                .clone()
                .map(|root| Pool::new(root, config.worker_count))
        };
        let pool_count = 1 + usize::from(rollout.is_some());
        Self {
            normal: Arc::new(Semaphore::new(config.normal)),
            long_lived: Arc::new(Semaphore::new(config.long_lived)),
            queue: Arc::new(Semaphore::new(
                config.queue * config.worker_count * pool_count,
            )),
            config,
            observe,
            rules,
            pool,
            rollout,
        }
    }

    pub fn reject(&self, event: &'static str, status: StatusCode) -> Response<ResponseBody> {
        self.observe.event(event, status.as_u16());
        Response::builder()
            .status(status)
            .header(header::CONNECTION, "close")
            .body(
                http_body_util::Empty::new()
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
            .unwrap()
    }

    async fn acquire_fixed(&self, long_lived: bool) -> Option<OwnedSemaphorePermit> {
        let slots = if long_lived {
            &self.long_lived
        } else {
            &self.normal
        };
        if let Ok(permit) = slots.clone().try_acquire_owned() {
            return Some(permit);
        }
        let _queued = self.queue.try_acquire().ok()?;
        timeout(self.config.queue_timeout, slots.clone().acquire_owned())
            .await
            .ok()?
            .ok()
    }

    async fn acquire(&self, dedicated: bool) -> Result<Reservation, AcquireError> {
        let (pool, generation) = match &self.rollout {
            Some(rollout) => {
                let (pool, generation) = rollout.select()?;
                (Some(pool), Some(generation))
            }
            None => (self.pool.as_ref(), None),
        };
        if let Some(pool) = pool {
            let limit = if dedicated {
                self.config.long_lived
            } else {
                self.config.normal
            };
            return pool
                .acquire(dedicated, limit, &self.queue, self.config.queue_timeout)
                .await
                .map(|lease| Reservation::Pooled {
                    lease,
                    _generation: generation,
                });
        }
        self.acquire_fixed(dedicated)
            .await
            .map(|permit| Reservation::Fixed { _permit: permit })
            .ok_or(AcquireError::Full)
    }

    pub async fn handle(
        &self,
        mut request: Request<Incoming>,
        websocket: bool,
        metadata: Client,
    ) -> Response<ResponseBody> {
        if metadata.https && !tls_host_matches(&request, &metadata) {
            return self.reject("tls_host_rejected", StatusCode::MISDIRECTED_REQUEST);
        }
        let route = policy::route(request.uri().path(), &self.config.value);
        let idle = route
            .and_then(|value| value["idle_seconds"].as_u64())
            .map_or(DEFAULT_IDLE, Duration::from_secs);
        let dedicated = websocket || route.is_some_and(|value| value["mode"] == "sse");
        let mut permit = match self.acquire(dedicated).await {
            Ok(permit) => permit,
            Err(AcquireError::Unavailable) => {
                return self.reject("worker_unavailable", StatusCode::SERVICE_UNAVAILABLE);
            }
            Err(AcquireError::Full) => {
                return self.reject("worker_capacity", StatusCode::SERVICE_UNAVAILABLE);
            }
        };

        let downstream_upgrade = websocket.then(|| upgrade::on(&mut request));
        let expected_accept = websocket.then(|| websocket_accept(request.headers()));
        let offered_protocols = if websocket {
            request
                .headers()
                .get_all("sec-websocket-protocol")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(',').map(str::trim))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let (mut parts, incoming) = request.into_parts();
        let head_method = parts.method == Method::HEAD;
        let had_length = parts.headers.contains_key(header::CONTENT_LENGTH);
        if let Err(status) = policy::sanitize(&mut parts.headers, websocket) {
            return self.reject("request_rejected", status);
        }
        if !websocket {
            parts
                .headers
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            if had_length && let Some(length) = incoming.size_hint().exact() {
                parts
                    .headers
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
            }
        }
        insert_metadata(&mut parts.headers, &metadata);

        let target = match &permit {
            Reservation::Pooled { lease, .. } => lease.socket(),
            Reservation::Fixed { .. } => &self.config.socket,
        };
        let socket = match timeout(UPSTREAM_CONNECT, UnixStream::connect(target)).await {
            Ok(Ok(socket)) => socket,
            _ => {
                if let Reservation::Pooled { lease, .. } = &permit {
                    lease.connect_failed();
                }
                return self.reject("worker_unavailable", StatusCode::SERVICE_UNAVAILABLE);
            }
        };
        let transport = Transport::new(socket, idle).inspect_response();
        let mut builder = client::conn::http1::Builder::new();
        builder.max_buf_size(HEAD_LIMIT).max_headers(HEADER_COUNT);
        let Ok((mut sender, conn)) = builder.handshake(TokioIo::new(transport)).await else {
            return self.reject("worker_protocol_error", StatusCode::BAD_GATEWAY);
        };
        let connection = AbortOnDrop(tokio::spawn(conn.with_upgrades()));
        let upload_error = Arc::new(AtomicU16::new(0));
        let upload = StreamBody::new(
            incoming,
            self.config.stream_buffer,
            Some(self.config.body_limit),
            idle,
            true,
            upload_error.clone(),
        );
        let request = Request::from_parts(parts, upload);
        let mut response = match timeout(RESPONSE_START, sender.send_request(request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => {
                let status = StatusCode::from_u16(upload_error.load(Ordering::Relaxed))
                    .unwrap_or(StatusCode::BAD_GATEWAY);
                return self.reject("proxy_request_failed", status);
            }
            Err(_) => return self.reject("worker_response_timeout", StatusCode::GATEWAY_TIMEOUT),
        };
        let status = response.status();
        if status == StatusCode::SWITCHING_PROTOCOLS {
            let Some(downstream) = downstream_upgrade else {
                return self.reject("unexpected_upgrade", StatusCode::BAD_GATEWAY);
            };
            let accept_matches = response
                .headers()
                .get("sec-websocket-accept")
                .and_then(|value| value.to_str().ok())
                == expected_accept.as_deref();
            if !accept_matches
                || !selected_protocol_is_offered(response.headers(), &offered_protocols)
            {
                return self.reject("upgrade_response_rejected", StatusCode::BAD_GATEWAY);
            }
            let upstream = upgrade::on(&mut response);
            let (mut parts, _) = response.into_parts();
            if policy::sanitize(&mut parts.headers, true).is_err() {
                return self.reject("upgrade_response_rejected", StatusCode::BAD_GATEWAY);
            }
            let observe = self.observe.clone();
            let buffer = self.config.stream_buffer;
            tokio::spawn(async move {
                let _slots = (permit, metadata.socket_slot);
                let _connection = connection;
                relay_websocket(downstream, upstream, observe, idle, buffer).await;
            });
            return Response::from_parts(
                parts,
                http_body_util::Empty::new()
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            );
        }

        if !dedicated && is_sse(response.headers()) {
            let promoted = match &mut permit {
                Reservation::Pooled { lease, .. } => lease.promote(self.config.long_lived),
                Reservation::Fixed { _permit } => self
                    .long_lived
                    .clone()
                    .try_acquire_owned()
                    .is_ok_and(|long_lived| {
                        *_permit = long_lived;
                        true
                    }),
            };
            if !promoted {
                return self.reject("stream_capacity", StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        let (mut parts, incoming) = response.into_parts();
        let representation_length = if head_method || status == StatusCode::NOT_MODIFIED {
            parts.headers.get(header::CONTENT_LENGTH).cloned()
        } else {
            None
        };
        if policy::sanitize(&mut parts.headers, false).is_err() {
            return self.reject("worker_response_rejected", StatusCode::BAD_GATEWAY);
        }
        if let Some(length) = representation_length {
            parts.headers.insert(header::CONTENT_LENGTH, length);
        }
        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        let error_status = Arc::new(AtomicU16::new(0));
        let stream = StreamBody::new(
            incoming,
            self.config.stream_buffer,
            None,
            idle,
            false,
            error_status.clone(),
        );
        let body = ResponseStream {
            stream,
            _connection: connection,
            _permit: permit,
            observe: self.observe.clone(),
            status,
            error_status,
            complete: false,
        };
        Response::from_parts(parts, body.boxed_unsync())
    }
}

fn tls_host_matches(request: &Request<Incoming>, metadata: &Client) -> bool {
    let authority = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<hyper::http::uri::Authority>().ok());
    let Some(authority) = authority else {
        return false;
    };
    let host = authority.host();
    match &metadata.server_name {
        Some(name) => name.eq_ignore_ascii_case(host),
        None => host.parse::<std::net::IpAddr>().ok() == Some(metadata.local.ip()),
    }
}

fn insert_metadata(headers: &mut hyper::HeaderMap, metadata: &Client) {
    headers.insert(
        "x-unifasty-client-ip",
        metadata.peer.ip().to_string().parse().unwrap(),
    );
    headers.insert(
        "x-unifasty-client-port",
        HeaderValue::from(metadata.peer.port()),
    );
    headers.insert(
        "x-unifasty-server-ip",
        metadata.local.ip().to_string().parse().unwrap(),
    );
    headers.insert(
        "x-unifasty-server-port",
        HeaderValue::from(metadata.local.port()),
    );
    let scheme = if metadata.https { "https" } else { "http" };
    headers.insert("x-unifasty-scheme", HeaderValue::from_static(scheme));
}

fn websocket_accept(headers: &hyper::HeaderMap) -> String {
    let mut key = headers["sec-websocket-key"].as_bytes().to_vec();
    key.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, &key).as_ref())
}

fn selected_protocol_is_offered(headers: &hyper::HeaderMap, offered: &[String]) -> bool {
    let mut values = headers.get_all("sec-websocket-protocol").iter();
    let Some(value) = values.next() else {
        return true;
    };
    values.next().is_none()
        && value
            .to_str()
            .is_ok_and(|value| offered.iter().any(|protocol| protocol == value))
}

fn is_sse(headers: &hyper::HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
}

struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ResponseStream {
    stream: StreamBody,
    _connection: AbortOnDrop<Result<(), hyper::Error>>,
    _permit: Reservation,
    observe: Observe,
    status: StatusCode,
    error_status: Arc<AtomicU16>,
    complete: bool,
}

impl Body for ResponseStream {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_frame(cx);
        this.complete = matches!(result, Poll::Ready(None));
        result
    }

    fn is_end_stream(&self) -> bool {
        self.stream.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.stream.size_hint()
    }
}

impl Drop for ResponseStream {
    fn drop(&mut self) {
        let error = self.error_status.load(Ordering::Relaxed);
        if error != 0 {
            self.observe.event("worker_stream_failed", error);
        } else if self.complete || self.is_end_stream() {
            self.observe.event("http_response", self.status.as_u16());
        } else {
            self.observe
                .event("downstream_stream_closed", self.status.as_u16());
        }
    }
}

async fn relay_websocket(
    downstream: upgrade::OnUpgrade,
    upstream: upgrade::OnUpgrade,
    observe: Observe,
    idle: Duration,
    buffer: usize,
) {
    let Ok(Ok((downstream, upstream))) = timeout(UPGRADE_START, async {
        tokio::try_join!(downstream, upstream)
    })
    .await
    else {
        observe.event("upgrade_failed", 0);
        return;
    };
    observe.event("websocket_open", 101);
    let progress: Progress = Arc::new(std::sync::Mutex::new(Instant::now()));
    let mut downstream =
        Transport::new(TokioIo::new(downstream), idle).watch_progress(progress.clone());
    let mut upstream =
        Transport::new(TokioIo::new(upstream), idle).watch_progress(progress.clone());
    let event = tokio::select! {
        result = copy_bidirectional_with_sizes(&mut downstream, &mut upstream, buffer, buffer) => {
            if result.is_ok() { "websocket_closed" } else { "websocket_io_failed" }
        }
        _ = idle_tunnel(progress, idle) => "websocket_idle",
    };
    observe.event(event, 0);
}
