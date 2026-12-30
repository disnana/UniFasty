mod body;
mod config;
mod observe;
mod policy;
mod pool;
mod proxy;
mod rollout;
mod rules;
mod signed;
mod transport;

use std::convert::Infallible;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use hyper::StatusCode;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::config::Config;
use crate::observe::Observe;
use crate::policy::{HEAD_LIMIT, HEADER_COUNT};
use crate::proxy::{Client, DEFAULT_IDLE, Proxy};
use crate::transport::{ReadHeadError, Transport, request_head};

const PREHEADER_SLOTS: usize = 32;
const TLS_HANDSHAKES: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const REJECTION_TIMEOUT: Duration = Duration::from_secs(1);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(65);

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(event) => {
            eprintln!("{}", serde_json::json!({"event": event}));
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), &'static str> {
    let config = Config::load()?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| "signal_setup_failed")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "signal_setup_failed")?;
    let listener = TcpListener::bind(config.address)
        .await
        .map_err(|_| "listener_bind_failed")?;
    let local = listener
        .local_addr()
        .map_err(|_| "listener_address_failed")?;
    let pool_count = 1 + usize::from(config.rollout_root.is_some());
    let total =
        (config.normal + config.long_lived + config.queue) * config.worker_count * pool_count
            + PREHEADER_SLOTS;
    let sockets = Arc::new(Semaphore::new(total));
    let handshakes = Arc::new(Semaphore::new(TLS_HANDSHAKES));
    let rules = rules::Rules::new(&config.value)?;
    let observe = Observe::new();
    let (control, rollout) = match &config.rollout_root {
        Some(root) => {
            let (control, rollout) = rollout::Control::new(root, config.worker_count)?;
            (
                Some(tokio::spawn(control.run(observe.clone()))),
                Some(rollout),
            )
        }
        None => (None, None),
    };
    let proxy = Arc::new(Proxy::new(config, observe, rules, rollout));
    let mut active = JoinSet::new();

    proxy.observe.event("listener_ready", 0);
    let outcome = loop {
        tokio::select! {
            biased;
            _ = terminate.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            Some(result) = active.join_next(), if !active.is_empty() => {
                if result.is_err() {
                    proxy.observe.event("connection_task_failed", 0);
                }
            }
            result = listener.accept() => {
                let (socket, peer) = match result {
                    Ok(accepted) => accepted,
                    Err(_) => break Err("listener_accept_failed"),
                };
                let Ok(slot) = sockets.clone().try_acquire_owned() else {
                    proxy.observe.event("socket_capacity", 0);
                    continue;
                };
                if socket.set_nodelay(true).is_err() {
                    proxy.observe.event("socket_setup_failed", 0);
                    continue;
                }
                let metadata = Client {
                    peer,
                    local,
                    https: proxy.config.tls.is_some(),
                    server_name: None,
                    socket_slot: Arc::new(slot),
                };
                active.spawn(accept(socket, metadata, proxy.clone(), handshakes.clone()));
            }
        }
    };

    drop(listener);
    if let Some(control) = control {
        control.abort();
        let _ = control.await;
    }
    proxy.observe.event("listener_draining", 0);
    let drained = timeout(SHUTDOWN_TIMEOUT, async {
        while let Some(result) = active.join_next().await {
            if result.is_err() {
                proxy.observe.event("connection_task_failed", 0);
            }
        }
        // 101 後も relay が接続枠を保持しているため、全枠が戻るまで待つ。
        let _slots = sockets.acquire_many(total as u32).await.unwrap();
    })
    .await;
    if drained.is_err() {
        return Err("listener_drain_timeout");
    }
    outcome
}

async fn accept(
    socket: TcpStream,
    mut metadata: Client,
    proxy: Arc<Proxy>,
    handshakes: Arc<Semaphore>,
) {
    let Some(tls) = &proxy.config.tls else {
        serve(socket, metadata, proxy).await;
        return;
    };
    let Ok(slot) = handshakes.try_acquire_owned() else {
        proxy.observe.event("tls_handshake_capacity", 0);
        return;
    };
    let result = timeout(HANDSHAKE_TIMEOUT, tls.accept(socket)).await;
    drop(slot);
    let socket = match result {
        Ok(Ok(socket)) => socket,
        Ok(Err(_)) => {
            proxy.observe.event("tls_handshake_failed", 0);
            return;
        }
        Err(_) => {
            proxy.observe.event("tls_handshake_timeout", 0);
            return;
        }
    };
    metadata.server_name = socket.get_ref().1.server_name().map(str::to_owned);
    serve(socket, metadata, proxy).await;
}

async fn serve<I>(mut socket: I, metadata: Client, proxy: Arc<Proxy>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (prefix, websocket) = match timeout(HEADER_TIMEOUT, request_head(&mut socket)).await {
        Ok(Ok((prefix, end))) => match policy::validate(&prefix[..end], &proxy.config.value) {
            Ok(websocket) => (prefix, websocket),
            Err(status) => return reject_head(&mut socket, &proxy.observe, status).await,
        },
        Ok(Err(ReadHeadError::Empty)) => return,
        Ok(Err(ReadHeadError::Invalid)) => {
            return reject_head(&mut socket, &proxy.observe, StatusCode::BAD_REQUEST).await;
        }
        Ok(Err(ReadHeadError::Oversize)) => {
            return reject_head(
                &mut socket,
                &proxy.observe,
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            )
            .await;
        }
        Err(_) => {
            return reject_head(&mut socket, &proxy.observe, StatusCode::REQUEST_TIMEOUT).await;
        }
    };

    let observer = proxy.observe.clone();
    let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
        let proxy = proxy.clone();
        let metadata = metadata.clone();
        async move {
            if let Err(status) = proxy.rules.check(
                metadata.peer.ip(),
                request.method(),
                request.uri().path(),
                &proxy.config.value,
                &proxy.observe,
            ) {
                return Ok::<_, Infallible>(proxy.reject("policy_rejected", status));
            }
            Ok::<_, Infallible>(proxy.handle(request, websocket, metadata).await)
        }
    });
    let transport = Transport::new(socket, DEFAULT_IDLE).replay(prefix);
    let result = http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(HEAD_LIMIT)
        .max_headers(HEADER_COUNT)
        .serve_connection(TokioIo::new(transport), service)
        .with_upgrades()
        .await;
    if result.is_err() {
        observer.event("downstream_connection_failed", 0);
    }
}

async fn reject_head(
    socket: &mut (impl AsyncWrite + Unpin),
    observe: &Observe,
    status: StatusCode,
) {
    observe.event("request_head_rejected", status.as_u16());
    let reason = status.canonical_reason().unwrap_or("");
    let reply = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        status.as_u16(),
    );
    let _ = timeout(REJECTION_TIMEOUT, async {
        socket.write_all(reply.as_bytes()).await?;
        socket.shutdown().await
    })
    .await;
}
