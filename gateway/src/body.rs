use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use hyper::StatusCode;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tokio::time::{Instant, Sleep, sleep};

pub struct StreamBody {
    incoming: Incoming,
    pending: Bytes,
    chunk_limit: usize,
    remaining: Option<u64>,
    idle: Duration,
    timer: Pin<Box<Sleep>>,
    uploading: bool,
    error_status: Arc<AtomicU16>,
}

impl StreamBody {
    pub fn new(
        incoming: Incoming,
        chunk_limit: usize,
        remaining: Option<u64>,
        idle: Duration,
        uploading: bool,
        error_status: Arc<AtomicU16>,
    ) -> Self {
        Self {
            incoming,
            pending: Bytes::new(),
            chunk_limit,
            remaining,
            idle,
            timer: Box::pin(sleep(idle)),
            uploading,
            error_status,
        }
    }

    fn fail(&self, request_status: StatusCode) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let status = if self.uploading {
            request_status
        } else {
            StatusCode::BAD_GATEWAY
        };
        self.error_status.store(status.as_u16(), Ordering::Relaxed);
        Poll::Ready(Some(Err(io::ErrorKind::InvalidData.into())))
    }
}

impl Body for StreamBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.pending.is_empty() {
            match Pin::new(&mut this.incoming).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => this.pending = data,
                    Err(_) => return this.fail(StatusCode::BAD_REQUEST),
                },
                Poll::Ready(Some(Err(_))) => return this.fail(StatusCode::BAD_REQUEST),
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending if this.timer.as_mut().poll(cx).is_ready() => {
                    return this.fail(StatusCode::REQUEST_TIMEOUT);
                }
                Poll::Pending => return Poll::Pending,
            }

            if let Some(remaining) = &mut this.remaining {
                let count = this.pending.len() as u64;
                if count > *remaining {
                    return this.fail(StatusCode::PAYLOAD_TOO_LARGE);
                }
                *remaining -= count;
            }
        }
        this.timer.as_mut().reset(Instant::now() + this.idle);
        let size = this.pending.len().min(this.chunk_limit);
        Poll::Ready(Some(Ok(Frame::data(this.pending.copy_to_bytes(size)))))
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.incoming.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.incoming.size_hint();
        let pending = self.pending.len() as u64;
        if let Some(exact) = hint.exact() {
            hint.set_exact(exact.saturating_add(pending));
        }
        hint
    }
}
